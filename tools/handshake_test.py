"""Phase 5 handshake test on the two boards.

    python tools/handshake_test.py --sn-a <ST-LINK SN> --port-a COM15 --sn-b <ST-LINK SN> --port-b COM16

  1. 100 handshakes in a row, each started with REKEY. All must confirm at the first try.
  2. 20 resets of node A, with node B running: time from reset to CONFIRMED.
  3. Node B is missing at first: node A must try every second and succeed once node B runs.

Provision the boards first (tools/provision.py). Flashes both boards; the keys stay.
Needs pyserial and STM32_Programmer_CLI on PATH. Exit code 0 = passed.
"""
import argparse
import json
import statistics
import subprocess
import sys
import time

import serial

from link_test import ROOT, flash

FRAMES = 42
MHZ = 144
# Judged from after start-up: node B's first REQUESTs find nobody on the bus to acknowledge them.
MUST_NOT_CHANGE = ("tp_err", "trng", "err", "boff", "full", "ovf", "hwlost", "drop")


class Board:
    def __init__(self, name, port, log):
        self.name = name
        self.port = serial.Serial(port, 921600, timeout=0)
        self.log = log
        self.pending = b""
        self.messages = []

    def read(self):
        *lines, self.pending = (self.pending + self.port.read(65536)).split(b"\n")
        for raw in lines:
            text = raw.decode("ascii", "replace").strip()
            text = text[max(text.rfind('{"n":'), 0):]  # after a reset: half a line, then a new one
            self.log.write(f"{time.time():.3f} {self.name} {text}\n")
            try:
                message = json.loads(text)
            except ValueError:
                continue  # cut off by a reset; anything missing is noticed below
            if message.get("n") == self.name:
                message["at"] = time.monotonic()
                self.messages.append(message)

    def send(self, command):
        self.port.write(command.encode("ascii") + b"\n")

    def wait(self, kind, seconds, accept=lambda message: True):
        """Takes messages up to the first fitting one and returns it; None after the time limit."""
        deadline = time.monotonic() + seconds
        while True:
            self.read()
            while self.messages:
                message = self.messages.pop(0)
                if message.get("t") == kind and accept(message):
                    return message
            if time.monotonic() > deadline:
                return None
            time.sleep(0.002)

    def clear(self):
        self.read()
        self.messages.clear()


def confirmed(message):
    return message["state"] == "CONFIRMED"


def show(what, values):
    print(f"  {what:<34} median {statistics.median(values):9.3f}   min {min(values):9.3f}   "
          f"max {max(values):9.3f}")


def diag(board):
    board.send("STATS")
    return board.wait("diag", 2)


def changes(board, before):
    """The board's counters now, and those that should not have moved but did."""
    now = diag(board)
    return now, [f"node {board.name}: {key} went from {before[key]} to {now[key]}"
                 for key in MUST_NOT_CHANGE if now[key] != before[key]]


def test_rekey(a, b, count, problems):
    results = {"A": [], "B": []}
    before = {board.name: diag(board) for board in (a, b)}
    for i in range(count):
        a.clear()
        b.clear()
        a.send("REKEY")
        for board in (a, b):
            m = board.wait("hs", 3)
            if m is None:
                problems.append(f"handshake {i + 1}: no result from node {board.name}")
                return
            if not confirmed(m) or m["tries"] != 1 or m["frames"] != FRAMES:
                problems.append(f"handshake {i + 1}, node {board.name}: {m['state']}, "
                                f"try {m['tries']}, {m['frames']} frames")
            results[board.name].append(m)
    print(f"1. {count} handshakes with REKEY, {FRAMES} CAN FD frames each; times in ms")
    for name, r in results.items():
        show(f"node {name} X25519", [m["x25519_cyc"] / MHZ / 1000 for m in r])
        show(f"node {name} encapsulate", [m["encaps_cyc"] / MHZ / 1000 for m in r])
        show(f"node {name} decapsulate", [m["decaps_cyc"] / MHZ / 1000 for m in r])
        show(f"node {name} transcript hash and HKDF", [m["hkdf_cyc"] / MHZ / 1000 for m in r])
    for name, key, what in (("A", "tx1_us", "HELLO"), ("B", "tx1_us", "CT_A"), ("A", "tx2_us", "CT_B"),
                            ("A", "tx3_us", "CONFIRM_A"), ("B", "tx2_us", "CONFIRM_B")):
        show(f"send {what}", [m[key] / 1000 for m in results[name]])
    show("all five messages", [(m["bus_us"] + n["bus_us"]) / 1000 for m, n in zip(*results.values())])
    show("REKEY to CONFIRMED, node A", [m["total_us"] / 1000 for m in results["A"]])
    show("HELLO to CONFIRM_B sent, node B", [m["total_us"] / 1000 for m in results["B"]])
    for board in (a, b):
        s, changed = changes(board, before[board.name])
        made = sum(m["prepared"] for m in results[board.name])
        print(f"  node {board.name}: ephemeral key made ahead in {made} of {count}; longest pass of the main loop "
              f"{s['pass_us'] / 1000:.2f} ms")
        print(f"  node {board.name}: peak stack {s['stack']} bytes, bus errors at start-up {s['err']}")
        problems += changed
        if s["session"] != 1:
            problems.append(f"node {board.name}: no session at the end")


def test_reset(a, sn_a, count, problems):
    times = []
    for i in range(count):
        a.clear()
        subprocess.run(["STM32_Programmer_CLI", "-c", "port=SWD", f"sn={sn_a}", "mode=HOTPLUG", "-rst"],
                       capture_output=True, check=True)
        m = a.wait("hs", 4, lambda m: m["sess"] <= 1)
        if m is None or not confirmed(m) or m["tries"] != 1:
            problems.append(f"reset {i + 1}: {'no result' if m is None else m['state']}")
        else:
            times.append(m["up_ms"])
    if times:
        print(f"2. {count} resets of node A, node B running; times in ms (1 ms steps)")
        show("start to CONFIRMED, node A", times)


def test_retry(a, sn_b, problems):
    flash(sn_b, "can_loopback.elf")  # node B is off the bus
    a.clear()
    a.send("REKEY")
    first = a.wait("hs", 3)
    second = a.wait("hs", 3)
    if first is None or second is None or "TIMEOUT" not in (first["state"], second["state"]):
        problems.append("node A alone: no timeouts")
        return
    gap = second["at"] - first["at"]
    flash(sn_b, "securecan_b.elf")
    done = a.wait("hs", 5, confirmed)
    if done is None:
        problems.append("node A did not succeed after node B came back")
        return
    if not 0.9 < gap < 1.1:
        problems.append(f"node A tried again after {gap:.2f} s instead of 1 s")
    print(f"3. node B missing at first: a try every {gap:.2f} s, CONFIRMED at try {done['tries']}")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    for name in ("a", "b"):
        parser.add_argument(f"--sn-{name}", required=True)
        parser.add_argument(f"--port-{name}", required=True)
    args = parser.parse_args()

    log_path = ROOT / "captures" / time.strftime("handshake_%Y%m%d_%H%M%S.txt")
    log_path.parent.mkdir(exist_ok=True)
    problems = []
    with open(log_path, "w", encoding="ascii", errors="replace") as log:
        flash(args.sn_a, "can_loopback.elf")  # off the bus until node B is ready
        a = Board("A", args.port_a, log)
        b = Board("B", args.port_b, log)
        flash(args.sn_b, "securecan_b.elf")
        a.clear()
        flash(args.sn_a, "securecan_a.elf")
        first = a.wait("hs", 5)
        if first is None or not confirmed(first):
            problems.append("no handshake after start-up; are both boards provisioned?")
        else:
            time.sleep(0.2)
            test_rekey(a, b, 100, problems)
            test_reset(a, args.sn_a, 20, problems)
            test_retry(a, args.sn_b, problems)
    print("problems: " + ("; ".join(problems) if problems else "none"))
    print(f"{'FAILED' if problems else 'PASSED'}, log: {log_path}")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
