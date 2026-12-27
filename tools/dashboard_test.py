"""Phase 7 test: starts the dashboard, uses every button as the page does, and checks the boards' answers.

    python tools/dashboard_test.py [--port-a COM15] [--port-b COM16] [--seconds 20]

Both boards must run securecan_a.elf and securecan_b.elf, provisioned and connected. Exit code 0 = passed.
Needs the dashboard's packages and websockets.
"""
import argparse
import asyncio
import json
import re
import subprocess
import sys
import time
import urllib.request
from collections import Counter
from pathlib import Path

import websockets

ROOT = Path(__file__).resolve().parent.parent
HTTP = 8123


class Page:
    def __init__(self, socket):
        self.socket = socket
        self.seen = []
        self.answers = []

    async def read(self, seconds, until=lambda m: False):
        """Collects messages; returns the first fitting one."""
        deadline = time.monotonic() + seconds
        while (left := deadline - time.monotonic()) > 0:
            try:
                data = json.loads(await asyncio.wait_for(self.socket.recv(), left))
            except asyncio.TimeoutError:
                return None
            if "sent" in data:
                self.answers.append(data["sent"])
                continue
            self.online = data["online"]
            self.seen += data["messages"]
            for m in data["messages"]:
                if until(m):
                    return m
        return None

    async def click(self, node, command, until, problems, seconds=3):
        await self.socket.send(json.dumps({"node": node, "cmd": command}))
        found = await self.read(seconds, until)
        print(f"  {node} {command:<17} {'ok' if found else 'NO EFFECT'}")
        if not found:
            problems.append(f"{node} {command} had no effect")


def stat(node, key, value):
    return lambda m: m["n"] == node and m["t"] in ("stat", "sys") and m.get(key) == value


async def run(seconds):
    problems = []
    url = f"ws://127.0.0.1:{HTTP}/ws"
    for origin in (None, "http://example.com", "http://127.0.0.1:1"):
        try:
            async with websockets.connect(url, origin=origin):
                problems.append(f"accepted a connection from {origin}")
        except websockets.exceptions.InvalidHandshake:
            pass
    async with websockets.connect(url, origin=f"http://127.0.0.1:{HTTP}", max_size=None) as socket:
        page = Page(socket)
        await page.read(3)
        if not all(page.online.values()):
            return [f"not both boards are online: {page.online}"]
        print("buttons:")
        for mode in ("SPOOF", "REPLAY", "TAMPER", "HS_REPLAY", "NORMAL"):
            await page.click("A", f"MODE {mode}", stat("A", "mode", mode), problems)
        for mode in ("UNPROTECTED", "PROTECTED"):
            await page.click("B", f"MODE {mode}", stat("B", "mode", mode), problems)
        for engine in ("SW", "HW"):
            for node in "AB":
                await page.click(node, f"CRYPTO {engine}", stat(node, "crypto", engine), problems)
        await page.click("A", "REKEY", lambda m: m["t"] == "hs" and m["n"] == "A" and m["state"] == "CONFIRMED",
                         problems)
        for node in "BA":
            await page.click("PC", f"ROTATE {node}", lambda m: m["n"] == "PC" and m["state"] == "DONE" and
                             m["node"] == node, problems, 8)
        for kind, verdict in (("FORGED", "BAD_SIGNATURE"), ("REPLAYED", "OLD_VERSION"), ("WRONG_NODE", "WRONG_NODE")):
            await page.click("PC", f"CERT {kind}", lambda m: m["n"] == "PC" and m["state"] == "ATTACK_DONE" and
                             m["a"] == m["b"] == verdict, problems, 8)
        for kind, verdict in (("FORGED", "BAD_SIGNATURE"), ("ROLLBACK", "ROLLBACK"), ("WRONG_NODE", "WRONG_NODE")):
            await page.click("PC", f"IMAGE {kind}", lambda m: m["n"] == "PC" and m["state"] == "ATTACK_DONE" and
                             m["about"] == "firmware" and m["a"] == m["b"] == verdict, problems, 8)
        # Nobody holds the brake pedal here: the update has to stop before the activation, and to go on waiting.
        await page.click("PC", "UPDATE B", lambda m: m["n"] == "PC" and m["state"] == "PRESS_BRAKE", problems, 15)
        for node in "AB":
            if not await page.read(3, lambda m: m["n"] == node and m["t"] == "fw" and
                                   min(m["bad_sig"], m["rollback"], m["wrong_node"]) > 0):
                problems.append(f"node {node} does not count images")
        for node in "AB":  # one of each is counted, or more if the buttons were used before
            if not await page.read(3, lambda m: m["n"] == node and m["t"] == "keys" and
                                   min(m["bad_sig"], m["old_ver"], m["wrong_node"]) > 0 and m["cert_ok"] > 1):
                problems.append(f"node {node} does not count certificates")
        await page.click("A", "RESET_STATS", lambda m: m["n"] == "A" and m["t"] == "stat" and m["sent"] < 60,
                         problems)
        await page.click("B", "RESET_STATS", lambda m: m["n"] == "B" and m["t"] == "stat" and m["acc"] < 60,
                         problems)
        page.answers.clear()
        for bad in ({"node": "A", "cmd": "PROV ERASE"}, {"node": "B", "cmd": "REKEY"}, {"node": "A", "cmd": "CUT 9"},
                    {"node": "A", "cmd": "MODE SPOOF\nREKEY"}, {"node": "C", "cmd": "REKEY"}, {"cmd": ["REKEY"]}, [1],
                    {"node": "PC", "cmd": "ROTATE C"}, {"node": "A", "cmd": "ROTATE B 99"},
                    {"node": "A", "cmd": "UDS BEGIN B"}, {"node": "PC", "cmd": "UPDATE C"}):
            await socket.send(json.dumps(bad))
        await page.read(1)
        if len(page.answers) != 11 or any(a["ok"] for a in page.answers):
            problems.append(f"commands that are not allowed: {page.answers}")
        long_hex = [m for m in page.seen if re.search(r"[0-9A-Fa-f]{16}", json.dumps(m))]
        page.seen.clear()
        await page.read(seconds)
        frames = [m["ctr"] for m in page.seen if m["n"] == "B" and m["t"] == "rx" and m["ok"]]
        gaps = sum(1 for x, y in zip(frames, frames[1:]) if y != x + 1)
        kinds = Counter((m["n"], m["t"]) for m in page.seen)
        print(f"{seconds} s: {len(frames)} accepted frames reached the page, {gaps} gaps; "
              + ", ".join(f"{n} {t}: {c}" for (n, t), c in sorted(kinds.items())))
        if gaps or len(frames) < 0.95 * 50 * seconds:
            problems.append(f"{len(frames)} frames, {gaps} gaps")
        rejected = [m for m in page.seen if m["n"] == "B" and m["t"] == "rx" and not m["ok"]]
        fail_safes = [m for m in page.seen if m["n"] == "B" and m["t"] == "fs" and m["on"]]
        if rejected or fail_safes:
            problems.append(f"in normal running {len(rejected)} frames rejected, {len(fail_safes)} fail-safes")
        long_hex += [m for m in page.seen if re.search(r"[0-9A-Fa-f]{16}", json.dumps(m))]
        if long_hex:
            problems.append(f"something like key material in the telemetry: {len(long_hex)} lines")
    return problems


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    parser.add_argument("--port-a", default="COM15")
    parser.add_argument("--port-b", default="COM16")
    parser.add_argument("--seconds", type=int, default=20)
    args = parser.parse_args()
    server = subprocess.Popen([sys.executable, str(ROOT / "dashboard" / "server.py"), "--port-a", args.port_a,
                               "--port-b", args.port_b, "--http", str(HTTP)])
    try:
        for _ in range(50):
            try:
                page = urllib.request.urlopen(f"http://127.0.0.1:{HTTP}/", timeout=1).read()
                break
            except OSError:
                time.sleep(0.1)
        problems = asyncio.run(run(args.seconds))
        if b"SecureCAN PQ" not in page:
            problems.append("the page is wrong")
    finally:
        server.terminate()
        server.wait()
    print("problems: " + ("; ".join(problems) if problems else "none"))
    print("FAILED" if problems else "PASSED")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
