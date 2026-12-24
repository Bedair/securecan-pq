"""Phase 2 two-board CAN FD test: flash both nodes, log both serial ports, judge the result.

    python tools/link_test.py --sn-a <ST-LINK SN> --port-a COM15 --sn-b <ST-LINK SN> --port-b COM16

Node A first gets the loopback program, which keeps it off the bus while node B starts. So every
counter covers the whole run, from power-up of the link to the end, with nothing subtracted.
Needs pyserial and STM32_Programmer_CLI on PATH. Exit code 0 = passed.
"""
import argparse
import json
import subprocess
import sys
import time
from pathlib import Path

import serial

ROOT = Path(__file__).resolve().parent.parent
BUILD = ROOT / "firmware" / "build"
MUST_BE_ZERO = ("lost", "bad", "rep", "restart", "full", "ovf", "hwlost",
                "err", "last", "tec", "rec", "boff", "drop")


def flash(sn, name):
    result = subprocess.run(
        ["STM32_Programmer_CLI", "-c", "port=SWD", f"sn={sn}", "-w", str(BUILD / name), "-v", "-rst"],
        capture_output=True, text=True)
    if result.returncode != 0 or "verified successfully" not in result.stdout:
        sys.exit(f"Flashing {name} to {sn} failed:\n{result.stdout}{result.stderr}")


class Node:
    def __init__(self, name, port):
        self.name = name
        self.port = serial.Serial(port, 921600, timeout=0)
        self.pending = b""
        self.boots = 0
        self.garbled = 0
        self.reports = []

    def read(self, log):
        """Logs complete lines; returns the newest report, or None."""
        *lines, self.pending = (self.pending + self.port.read(65536)).split(b"\n")
        newest = None
        for raw in lines:
            text = raw.decode("ascii", "replace").strip()
            log.write(f"{time.time():.3f} {self.name} {text}\n")
            try:
                message = json.loads(text)
                kind = message["t"]
            except (ValueError, KeyError, TypeError):
                self.garbled += 1
                continue
            if message.get("n") != self.name:
                continue  # left over from the loopback program
            if kind == "boot":
                self.boots += 1
                self.reports.clear()
            elif kind == "link":
                self.reports.append(message)
                newest = message
        return newest

    def problems(self, seconds):
        found = []
        if self.boots != 1:
            found.append(f"booted {self.boots} times instead of once")
        if self.garbled:
            found.append(f"{self.garbled} unreadable lines")
        if not self.reports:
            return found + ["no reports"]
        last = self.reports[-1]
        found += [f"{key}={last[key]}" for key in MUST_BE_ZERO if last[key] != 0]
        # One report per second, none missing.
        gaps = [b["ms"] - a["ms"] for a, b in zip(self.reports, self.reports[1:])]
        if any(gap > 1500 for gap in gaps):
            found.append(f"longest gap between reports {max(gaps)} ms")
        if last["ms"] < seconds * 1000:
            found.append(f"ran only {last['ms'] / 1000:.0f} s")
        return found


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    for name in ("a", "b"):
        parser.add_argument(f"--sn-{name}", required=True)
        parser.add_argument(f"--port-{name}", required=True)
    parser.add_argument("--seconds", type=int, default=600)
    args = parser.parse_args()

    log_path = ROOT / "captures" / time.strftime("link_%Y%m%d_%H%M%S.txt")
    log_path.parent.mkdir(exist_ok=True)

    flash(args.sn_a, "can_loopback.elf")
    node_b = Node("B", args.port_b)
    flash(args.sn_b, "securecan_b.elf")
    node_a = Node("A", args.port_a)
    flash(args.sn_a, "securecan_a.elf")

    with open(log_path, "w", encoding="ascii", errors="replace") as log:
        # Node A starts last, so its clock decides when the run is long enough.
        deadline = time.monotonic() + args.seconds + 15
        shown = 0
        while time.monotonic() < deadline:
            node_b.read(log)
            report = node_a.read(log)
            if report and report["ms"] // 60000 > shown:
                shown = report["ms"] // 60000
                print(f"{shown} min: sent {report['sent']}, lost {report['lost']}, "
                      f"errors {report['err']}", flush=True)
            if node_a.reports and node_a.reports[-1]["ms"] >= (args.seconds + 1) * 1000:
                break
            time.sleep(0.02)
        time.sleep(1.2)  # one more report from B, so it covers everything A counted
        node_b.read(log)

    problems = {n.name: n.problems(args.seconds) for n in (node_a, node_b)}
    if node_a.reports and node_b.reports:
        a, b = node_a.reports[-1], node_b.reports[-1]
        if not 0 <= a["sent"] - a["recv"] <= 1:  # one echo may still be on its way
            problems["A"].append(f"{a['sent'] - a['recv']} echoes missing")
        if b["recv"] < a["sent"] - 1:
            problems["B"].append(f"received {b['recv']} of {a['sent']} frames")
        if a["sent"] < args.seconds * 49:
            problems["A"].append(f"sent only {a['sent']} frames")
        for node, last in (("A", a), ("B", b)):
            print(node, json.dumps(last))
    for name, found in problems.items():
        print(f"node {name}: {'; '.join(found) if found else 'no problems'}")
    passed = not any(problems.values())
    print(f"{'PASSED' if passed else 'FAILED'} ({args.seconds} s), log: {log_path}")
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
