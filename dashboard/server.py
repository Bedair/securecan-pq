"""SecureCAN PQ dashboard: reads both boards' serial ports and serves one page.

    python dashboard/server.py [--port-a COM15] [--port-b COM16] [--http 8000]

Then open http://127.0.0.1:8000. It is reachable from this PC only. The boards send no key material, and
the page can send only the commands listed in COMMANDS. For key rotations and firmware updates this program is also
the signer: it uses the LMS keys in keys/lms_cert and keys/lms_firmware. The page never gets them. UPDATE sends the
firmware of the last build, firmware/build/securecan_a.bin or securecan_b.bin.
"""
import argparse
import asyncio
import json
import queue
import sys
import threading
import time
from contextlib import asynccontextmanager
from pathlib import Path
from urllib.parse import urlsplit

import serial
import uvicorn
from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
from lms_signer import SignerError  # noqa: E402
from rotate import RotationError, Rotator  # noqa: E402
from update import UpdateError, Updater, read_image  # noqa: E402

BAUD = 921600
BATCH_S = 0.05  # the page gets what arrived in this time as one message
KEPT = ("stat", "sys", "mode", "hs", "fs", "keys", "rot", "fw", "upd")  # the latest of each is sent to a page that opens later
COMMANDS = {
    "A": {"MODE NORMAL", "MODE SPOOF", "MODE REPLAY", "MODE TAMPER", "MODE HS_REPLAY", "REKEY",
          "CRYPTO HW", "CRYPTO SW", "RESET_STATS"},
    "B": {"MODE PROTECTED", "MODE UNPROTECTED", "CRYPTO HW", "CRYPTO SW", "RESET_STATS"},
}
PC_COMMANDS = {"ROTATE A", "ROTATE B", "CERT FORGED", "CERT REPLAYED", "CERT WRONG_NODE",
               "UPDATE A", "UPDATE B", "IMAGE FORGED", "IMAGE ROLLBACK", "IMAGE WRONG_NODE"}
NOT_SHOWN = ("pub", "cert", "uds", "udsin")  # lines on the way between the nodes and the signer
PAGE = Path(__file__).resolve().parent / "static" / "index.html"


class Board(threading.Thread):
    """Reads one port for ever; opens it again after the board was unplugged."""

    def __init__(self, port_name, received):
        super().__init__(daemon=True)
        self.port_name = port_name
        self.received = received  # called with each message, in this thread
        self.port = None
        self.node = None  # "A" or "B", as the board says
        self.last_heard = 0.0

    def run(self):
        while True:
            try:
                with serial.Serial(self.port_name, BAUD, timeout=0.05) as self.port:
                    self.read_lines()
            except serial.SerialException:
                self.port = None
                time.sleep(1)

    def read_lines(self):
        pending = b""
        while True:
            data = self.port.read(max(1, self.port.in_waiting))
            *lines, pending = (pending + data).split(b"\n")
            pending = pending[-1000:]
            for raw in lines:
                message = parse(raw)
                if message:
                    self.node = message["n"]
                    self.last_heard = time.monotonic()
                    self.received(message)

    def online(self):
        return self.port is not None and time.monotonic() - self.last_heard < 1.5

    def send(self, command):
        port = self.port
        if port is None:
            return False
        try:
            # The first line end closes whatever plugging in may have left in the board's input.
            port.write(b"\n" + command.encode("ascii") + b"\n")
        except serial.SerialException:
            return False
        return True


def parse(raw):
    """A telemetry line as a dict, or None. After a reset half a line may stand before a whole one."""
    text = raw.decode("ascii", "replace")
    try:
        message = json.loads(text[max(text.rfind('{"n":'), 0):])
    except ValueError:
        return None
    ok = isinstance(message, dict) and message.get("n") in COMMANDS and isinstance(message.get("t"), str)
    return message if ok else None


class SignerLink:
    """What tools/rotate.py and tools/update.py need of the boards, while the dashboard holds their ports."""

    def __init__(self, hub):
        self.hub = hub
        self.messages = queue.SimpleQueue()

    def send(self, node, command):
        if not self.hub.send(node, command):
            raise RotationError(f"node {node} is not connected")

    def read(self):
        found = []
        while not self.messages.empty():
            found.append(self.messages.get())
        return found


class Hub:
    """Collects the messages of both boards and passes them on to every open page."""

    def __init__(self, port_names):
        self.lock = threading.Lock()
        self.batch = []
        self.latest = {}
        self.pages = set()
        self.signing = None  # the SignerLink in use
        self.boards = [Board(name, self.received) for name in port_names]

    def received(self, message):
        with self.lock:
            if self.signing is not None:
                self.signing.messages.put(message)
            if message["t"] in NOT_SHOWN:
                return
            self.batch.append(message)
            if message["t"] in KEPT:
                self.latest[(message["n"], message["t"])] = message

    def online(self):
        return {node: any(b.node == node and b.online() for b in self.boards) for node in COMMANDS}

    async def run(self):
        while True:
            await asyncio.sleep(BATCH_S)
            with self.lock:
                batch, self.batch = self.batch, []
            text = json.dumps({"online": self.online(), "messages": batch})
            for page in list(self.pages):
                try:
                    await asyncio.wait_for(page.send_text(text), 2)
                except Exception:  # closed or stuck: drop this page, never the others
                    self.pages.discard(page)

    async def serve(self, page):
        with self.lock:
            known = list(self.latest.values())
        await page.send_text(json.dumps({"online": self.online(), "messages": known}))
        self.pages.add(page)
        try:
            while True:
                request = json.loads(await page.receive_text())
                await page.send_text(json.dumps({"sent": self.command(request)}))
        except (WebSocketDisconnect, ValueError):
            pass
        finally:
            self.pages.discard(page)

    def send(self, node, command):
        board = next((b for b in self.boards if b.node == node), None)
        return board is not None and board.send(command)

    def command(self, request):
        node = request.get("node") if isinstance(request, dict) else None
        command = request.get("cmd") if node == "PC" or node in COMMANDS else None
        if node == "PC":
            ok = command in PC_COMMANDS and self.start_signing(command)
        else:
            ok = command in COMMANDS.get(node, ()) and self.send(node, command)
        return {"node": node, "cmd": command, "ok": ok}

    def tell(self, state, **details):
        """Progress of the PC's own work, for the page."""
        self.received({"n": "PC", "t": "pc", "state": state, **details})

    def start_signing(self, command):
        with self.lock:
            if self.signing is not None:
                return False
            self.signing = SignerLink(self)
        threading.Thread(target=self.run_signing, args=(command,), daemon=True).start()
        return True

    def run_signing(self, command):
        action, what = command.split()
        about = "firmware" if action in ("UPDATE", "IMAGE") else "keys"

        def tell(state, **details):
            self.tell(state, about=about, **details)

        try:
            if action == "ROTATE":
                Rotator(self.signing, tell).rotate(what)
            elif action == "CERT":
                Rotator(self.signing, tell).attack(what)
            elif action == "UPDATE":
                Updater(self.signing, tell).update(what, read_image(f"securecan_{what.lower()}.bin"))
            else:
                Updater(self.signing, tell).attack(what)
        except (RotationError, UpdateError, SignerError) as error:
            tell("STOPPED", why=str(error))
        except Exception as error:  # the page must not wait for ever
            tell("STOPPED", why=f"{type(error).__name__} in the dashboard")
            raise
        finally:
            with self.lock:
                self.signing = None


def make_app(hub, http_port):
    origins = {f"{host}:{http_port}" for host in ("127.0.0.1", "localhost")}

    @asynccontextmanager
    async def lifespan(_):
        for board in hub.boards:
            board.start()
        task = asyncio.create_task(hub.run())
        yield
        task.cancel()

    app = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)

    @app.get("/")
    def index():
        return FileResponse(PAGE, headers={"Cache-Control": "no-store"})

    @app.websocket("/ws")
    async def websocket(page: WebSocket):
        # Any web page open in this browser could try to connect; only our own may give commands.
        if urlsplit(page.headers.get("origin", "")).netloc not in origins:
            await page.close(code=1008)
            return
        await page.accept()
        await hub.serve(page)

    return app


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    parser.add_argument("--port-a", default="COM15")
    parser.add_argument("--port-b", default="COM16")
    parser.add_argument("--http", type=int, default=8000)
    args = parser.parse_args()
    print(f"SecureCAN PQ dashboard: http://127.0.0.1:{args.http}   (Ctrl+C ends it)", flush=True)
    uvicorn.run(make_app(Hub([args.port_a, args.port_b]), args.http), host="127.0.0.1", port=args.http,
                log_level="warning", ws="wsproto")


if __name__ == "__main__":
    main()
