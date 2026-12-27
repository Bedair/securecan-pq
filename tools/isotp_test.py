"""Phase 4 ISO-TP test: 1000 messages of 2838 bytes each way, then 200 each way at the same time.

    python tools/isotp_test.py --sn-a <ST-LINK SN> --port-a COM15 --sn-b <ST-LINK SN> --port-b COM16

Flashes both boards, logs both serial ports and judges the output of firmware/app/isotp_main.c. Then the boards get
their bootloader and the firmware of the last build again.
Needs pyserial and STM32_Programmer_CLI on PATH. Exit code 0 = passed.
"""
import argparse
import json
import sys
import time

import serial

from install import install_build
from link_test import ROOT, flash

# Per phase: messages A sends, messages B sends, flow control frames per message.
PHASES = {1: (1000, 0, 1), 2: (0, 1000, 1), 3: (200, 200, 12)}
DATA_FRAMES = 46
MUST_BE_ZERO = ("err", "last", "tec", "rec", "boff", "full", "ovf", "hwlost", "drop")


def capture(ports, log, seconds):
    """Messages per node since its last start, until both have ended."""
    messages = {name: [] for name in ports}
    pending = {name: b"" for name in ports}
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        for name, port in ports.items():
            *lines, pending[name] = (pending[name] + port.read(65536)).split(b"\n")
            for raw in lines:
                text = raw.decode("ascii", "replace").strip()
                log.write(f"{time.time():.3f} {name} {text}\n")
                try:
                    message = json.loads(text)
                except ValueError:
                    message = {"n": name, "t": "garbled"}
                if message.get("n") != name:
                    continue  # left over from the previous program
                if message.get("t") == "start":
                    messages[name] = []
                messages[name].append(message)
        if all(m and m[-1].get("t") == "end" for m in messages.values()):
            break
        time.sleep(0.02)
    return messages


def judge(name, messages):
    if [m.get("t") for m in messages] != ["start", "isotp", "isotp", "isotp", "end"]:
        return ["output incomplete"]
    problems = []
    start, *phases, end = messages
    mhz = start["hz"] / 1e6
    own = 0 if name == "A" else 1
    if start["can"] != 1:
        problems.append("CAN did not start")
    for m in phases:
        counts = PHASES[m["phase"]]
        to_send, to_receive, flow = counts[own], counts[1 - own], counts[2]
        expected = {"sent": to_send, "recv": to_receive, "failed": 0, "bad": 0, "rxerr": 0,
                    "fsent": to_send * DATA_FRAMES + to_receive * flow,
                    "frecv": to_receive * DATA_FRAMES + to_send * flow}
        problems += [f"phase {m['phase']}: {k}={m[k]}, expected {v}"
                     for k, v in expected.items() if m[k] != v]
        line = f"phase {m['phase']} node {name}: sent {m['sent']}, received intact {m['recv']}"
        if m["sent"]:
            line += (f", {(m['fsent'] + m['frecv']) / (m['sent'] + m['recv']):g} frames per message, ms: "
                     + ", ".join(f"{k} {m[k] / mhz / 1000:.3f}" for k in ("median", "min", "max")))
        print(line)
    problems += [f"{key}={end[key]}" for key in MUST_BE_ZERO if end[key] != 0]
    if end["pass"] != 1:
        problems.append("the program reports a failure")
    return problems


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    for name in ("a", "b"):
        parser.add_argument(f"--sn-{name}", required=True)
        parser.add_argument(f"--port-{name}", required=True)
    args = parser.parse_args()

    log_path = ROOT / "captures" / time.strftime("isotp_%Y%m%d_%H%M%S.txt")
    log_path.parent.mkdir(exist_ok=True)
    flash(args.sn_a, "can_loopback.elf")  # off the bus until node B is ready
    with serial.Serial(args.port_a, 921600, timeout=0) as port_a, \
            serial.Serial(args.port_b, 921600, timeout=0) as port_b, \
            open(log_path, "w", encoding="ascii", errors="replace") as log:
        flash(args.sn_b, "isotp_b.elf")
        flash(args.sn_a, "isotp_a.elf")
        try:
            messages = capture({"A": port_a, "B": port_b}, log, 90)
        finally:
            install_build("A", args.sn_a)
            install_build("B", args.sn_b)

    problems = {name: judge(name, messages[name]) for name in ("A", "B")}
    for name, found in problems.items():
        print(f"node {name}: {'; '.join(found) if found else 'no problems'}")
    passed = not any(problems.values())
    print(f"{'PASSED' if passed else 'FAILED'}, log: {log_path}")
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
