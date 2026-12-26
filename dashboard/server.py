"""SecureCAN PQ dashboard: reads both boards' serial ports and serves one page.

    python dashboard/server.py [--port-a COM15] [--port-b COM16] [--http 8000]

Then open http://127.0.0.1:8000. It is reachable from this PC only. The boards send no key material, and
the page can send only the commands listed in COMMANDS.
"""
import argparse
import asyncio
import json
import threading
import time
from contextlib import asynccontextmanager
from pathlib import Path
from urllib.parse import urlsplit

import serial
import uvicorn
from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse

BAUD = 921600
BATCH_S = 0.05  # the page gets what arrived in this time as one message
KEPT = ("stat", "sys", "mode", "hs", "fs")  # the latest of each is sent to a page that opens later
COMMANDS = {
    "A": {"MODE NORMAL", "MODE SPOOF", "MODE REPLAY", "MODE TAMPER", "MODE HS_REPLAY", "REKEY",
          "CRYPTO HW", "CRYPTO SW", "RESET_STATS"},
    "B": {"MODE PROTECTED", "MODE UNPROTECTED", "CRYPTO HW", "CRYPTO SW", "RESET_STATS"},
}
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


class Hub:
    """Collects the messages of both boards and passes them on to every open page."""

    def __init__(self, port_names):
        self.lock = threading.Lock()
        self.batch = []
        self.latest = {}
        self.pages = set()
        self.boards = [Board(name, self.received) for name in port_names]

    def received(self, message):
        with self.lock:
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

    def command(self, request):
        node = request.get("node") if isinstance(request, dict) else None
        command = request.get("cmd") if node in COMMANDS else None
        board = next((b for b in self.boards if b.node == node), None)
        ok = command in COMMANDS.get(node, ()) and board is not None and board.send(command)
        return {"node": node, "cmd": command, "ok": ok}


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
