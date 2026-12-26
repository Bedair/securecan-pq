"""Rekey test with traffic: no legitimate frame may be refused when the session changes.

    python tools/rekey_test.py --sn-a <ST-LINK SN> --sn-b <ST-LINK SN> [--rekeys 120] [--restarts 100]

  1. Rekeys at random moments while node A sends its 50 frames/s in NORMAL. No frame refused or lost.
  2. Node B restarts alone. It has lost its key, so what node A still sends under the old session is
     NO_SESSION. No frame may be refused for any other reason, which would look like an attack.

Works through the dashboard, which can stay open and must be running (python dashboard/server.py). Node A
is reset too before each restart of node B, because it limits how often it answers a REQUEST.
Needs websockets, and STM32_Programmer_CLI on PATH. Exit code 0 = passed.
"""
import argparse
import asyncio
import json
import random
import sys
import time

import websockets

from link_test import ROOT

REJECTS = ("bad_tag", "stale", "far", "no_sess")


class Boards:
    """Both boards' telemetry, as the dashboard passes it on."""

    def __init__(self, socket, log):
        self.socket = socket
        self.log = log

    async def send(self, node, command):
        await self.socket.send(json.dumps({"node": node, "cmd": command}))

    async def collect(self, seconds, until=lambda m: False):
        """All messages of this time, or up to and including the first fitting one."""
        found = []
        deadline = time.monotonic() + seconds
        while (left := deadline - time.monotonic()) > 0:
            try:
                data = json.loads(await asyncio.wait_for(self.socket.recv(), left))
            except asyncio.TimeoutError:
                break
            messages = data.get("messages", [])
            for m in messages:
                self.log.write(f"{time.time():.3f} {json.dumps(m)}\n")
            found += messages
            if any(until(m) for m in messages):
                break
        return found


def of(messages, node, kind):
    return [m for m in messages if m["n"] == node and m["t"] == kind]


def confirmed(node):
    return lambda m: m["n"] == node and m["t"] == "hs" and m["state"] == "CONFIRMED"


async def reset(sn):
    process = await asyncio.create_subprocess_exec(
        "STM32_Programmer_CLI", "-c", "port=SWD", f"sn={sn}", "mode=HOTPLUG", "-rst",
        stdout=asyncio.subprocess.DEVNULL)
    if await process.wait() != 0:
        sys.exit("a board could not be reset")


async def test_rekeys(boards, count, problems):
    before = await boards.collect(0.6)
    done = 0
    refused = []
    for i in range(count):
        await boards.collect(random.uniform(0.2, 0.4))
        await boards.send("A", "REKEY")
        seen = await boards.collect(2, confirmed("A"))
        done += len([m for m in of(seen, "A", "hs") if m["state"] == "CONFIRMED"])
        refused += [m for m in of(seen, "B", "rx") if not m["ok"]]
    after = await boards.collect(0.8)
    refused += [m for m in of(after, "B", "rx") if not m["ok"]]
    first, last = of(before, "B", "stat")[-1], of(after, "B", "stat")[-1]
    delta = {k: last[k] - first[k] for k in REJECTS + ("acc", "lost", "fs_count")}
    print(f"1. {done} rekeys: {delta['acc']} frames accepted, "
          + ", ".join(f"{k} {delta[k]}" for k in REJECTS + ("lost", "fs_count")), flush=True)
    if done != count:
        problems.append(f"{done} of {count} rekeys confirmed")
    if any(delta[k] for k in REJECTS + ("lost", "fs_count")) or refused:
        problems.append(f"legitimate frames refused or lost during rekeys: {delta}")


async def test_restarts(boards, args, problems):
    good = 0
    hit = []
    no_session = 0
    for i in range(args.restarts):
        await reset(args.sn_a)
        await boards.collect(random.uniform(0.3, 0.5))
        await reset(args.sn_b)
        seen = await boards.collect(3, confirmed("A"))
        seen += await boards.collect(0.7)
        start = [k for k, m in enumerate(seen) if m["n"] == "B" and m["t"] == "boot"]
        stats = of(seen, "B", "stat")
        if not start or not of(seen, "A", "hs") or stats[-1]["sess"] != 1:
            problems.append(f"restart {i + 1}: no new session")
            continue
        good += 1
        no_session += stats[-1]["no_sess"]
        if any(stats[-1][k] for k in ("bad_tag", "stale", "far", "lost")):
            hit.append({k: stats[-1][k] for k in ("bad_tag", "stale", "far", "lost")})
    print(f"2. {good} restarts of node B: {len(hit)} with a legitimate frame refused as bad or lost; "
          f"{no_session} frames before the new session (NO_SESSION)", flush=True)
    if hit:
        problems.append(f"after {len(hit)} of {good} restarts: {hit[0]}")


async def run(args, log, problems):
    async with websockets.connect(f"ws://127.0.0.1:{args.http}/ws", origin=f"http://127.0.0.1:{args.http}",
                                  max_size=None) as socket:
        boards = Boards(socket, log)
        seen = await boards.collect(1)
        a, b = of(seen, "A", "stat"), of(seen, "B", "stat")
        if not a or not b or a[-1]["mode"] != "NORMAL" or b[-1]["sess"] != 1:
            sys.exit("both boards must be online with a session, and node A in NORMAL")
        await boards.send("A", "MODE NORMAL")  # ends whatever a new connection left in its input
        await boards.collect(0.3)
        await test_rekeys(boards, args.rekeys, problems)
        await test_restarts(boards, args, problems)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    parser.add_argument("--sn-a", required=True)
    parser.add_argument("--sn-b", required=True)
    parser.add_argument("--rekeys", type=int, default=120)
    parser.add_argument("--restarts", type=int, default=100)
    parser.add_argument("--http", type=int, default=8000)
    args = parser.parse_args()
    log_path = ROOT / "captures" / time.strftime("rekey_%Y%m%d_%H%M%S.txt")
    log_path.parent.mkdir(exist_ok=True)
    problems = []
    with open(log_path, "w", encoding="ascii") as log:
        asyncio.run(run(args, log, problems))
    print("problems: " + ("; ".join(problems) if problems else "none"))
    print(f"{'FAILED' if problems else 'PASSED'}, log: {log_path}")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
