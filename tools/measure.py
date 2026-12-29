"""Phase 7 measurements on the two boards.

    python tools/measure.py --sn-a <ST-LINK SN> --port-a COM15 --sn-b <ST-LINK SN> --port-b COM16

  1. At 50 frames/s, with the CMAC in hardware and in software: time to sign and to verify a frame,
     processor load of both nodes, calculated bus load.
  2. The highest rate of secured frames without a single one lost, also while the nodes rekey.
  3. As many frames as the bus takes: gives the real time of one frame, and with it the real bus load.

Provision the boards first. Flashes both boards. Exit code 0 = everything measured and no frame lost
where none may be.
"""
import argparse
import statistics
import sys
import time

from attack_test import collect, command
from handshake_test import Board, confirmed, diag
from link_test import ROOT, flash

MHZ = 144


def latest(messages, kind):
    return [m for m in messages if m["t"] == kind][-1]


def summary(values, digits=2):
    return (f"{statistics.median(values):.{digits}f} / {max(values):.{digits}f}")


def at_50(a, b, engine, seconds):
    for board in (a, b):
        command(board, f"CRYPTO {engine}")
    collect((a, b), 0.6)  # what was measured across the change
    seen = collect((a, b), seconds)
    sign = [m["sign_cyc"] / MHZ for m in seen["A"] if m["t"] == "stat"]
    verify = [m["cyc"] / MHZ for m in seen["B"] if m["t"] == "rx" and m["ok"]]
    print(f"  {engine}: sign {summary(sign)} us ({len(sign)} samples), "
          f"verify {summary(verify)} us ({len(verify)} samples)   (median / max)")
    for name in "AB":
        cpu = [m["cpu"] for m in seen[name] if m["t"] == "sys"]
        load = [m["load"] for m in seen[name] if m["t"] == "sys"]
        print(f"      node {name}: processor load mean {statistics.mean(cpu):.2f} %, max {max(cpu):.2f} %; "
              f"calculated bus load mean {statistics.mean(load):.3f} %", flush=True)


def at_rate(a, b, rate, seconds, rekey=False):
    """Returns (frames/s received, frames lost, cpu of A, cpu of B)."""
    command(a, f"RATE {rate}")
    before = collect((a, b), 0.6)
    start = latest(before["B"], "stat")
    messages = {"A": [], "B": []}
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if rekey:
            a.send("REKEY")
        part = collect((a, b), 0.5)
        for name in messages:
            messages[name] += part[name]
    end = latest(messages["B"], "stat")
    elapsed = end["ms"] - start["ms"]
    cpu = {name: statistics.median(m["cpu"] for m in messages[name] if m["t"] == "sys") for name in "AB"}
    rekeys = sum(1 for m in messages["A"] if m["t"] == "hs" and confirmed(m))
    command(a, "RATE 50")
    collect((a, b), 0.3)
    received = (end["acc"] - start["acc"]) / elapsed * 1000
    lost = (end["lost"] - start["lost"]) + sum(end[k] - start[k] for k in ("bad_tag", "stale", "far"))
    return received, lost, cpu["A"], cpu["B"], rekeys


def highest(a, b, rates, seconds, rekey):
    """The highest rate in the list at which nothing is lost, tried from below."""
    best = None
    for rate in rates:
        received, lost, cpu_a, cpu_b, rekeys = at_rate(a, b, rate, seconds, rekey)
        ok = lost == 0 and (rekey or received >= 0.99 * rate)
        print(f"    asked {rate:5d}/s: received {received:7.1f}/s, lost {lost:4d}, processor load "
              f"A {cpu_a:.0f} %, B {cpu_b:.0f} %" + (f", {rekeys} rekeys" if rekey else ""), flush=True)
        if not ok:
            break
        best = rate
    return best


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    for name in ("a", "b"):
        parser.add_argument(f"--sn-{name}", required=True)
        parser.add_argument(f"--port-{name}", required=True)
    args = parser.parse_args()
    log_path = ROOT / "captures" / time.strftime("measure_%Y%m%d_%H%M%S.txt")
    log_path.parent.mkdir(exist_ok=True)
    problems = []
    with open(log_path, "w", encoding="ascii", errors="replace") as log:
        flash(args.sn_a, "can_loopback.elf")  # off the bus until node B is ready
        a = Board("A", args.port_a, log)
        b = Board("B", args.port_b, log)
        flash(args.sn_b, "securecan_b.elf")
        a.clear()
        flash(args.sn_a, "securecan_a.elf")
        if a.wait("hs", 5, confirmed) is None:
            sys.exit("no handshake after start-up; are both boards provisioned?")
        collect((a, b), 1)

        print("1. 50 frames/s")
        for engine in ("HW", "SW"):
            at_50(a, b, engine, 15)
        for board in (a, b):
            command(board, "CRYPTO HW")

        print("2. highest rate without loss, hardware CMAC")
        steady = highest(a, b, (1000, 2000, 3000, 4000, 5000, 5500, 6000, 6500, 7000), 3, False)
        print("   the same with a rekey every 0.5 s")
        rekeying = highest(a, b, (500, 1000, 1500, 2000, 2500, 2750, 3000, 3250, 3500, 3750, 4000, 4500, 5000), 3, True)
        print(f"  highest rate: {steady}/s steady, {rekeying}/s while rekeying")
        for rate, rekey in ((steady, False), (rekeying, True)):
            if rate is None:
                problems.append("no rate without loss")
                continue
            received, lost, cpu_a, cpu_b, _ = at_rate(a, b, rate, 20, rekey)
            print(f"  confirmed for 20 s at {rate}/s{' with rekeys' if rekey else ''}: received "
                  f"{received:.1f}/s, lost {lost}, processor load A {cpu_a:.1f} %, B {cpu_b:.1f} %")
            if lost:
                problems.append(f"{lost} frames lost at {rate}/s")

        print("3. as fast as the bus takes them")
        for engine in ("HW", "SW"):
            for board in (a, b):
                command(board, f"CRYPTO {engine}")
            received, lost, cpu_a, cpu_b, _ = at_rate(a, b, 0, 10)
            print(f"  {engine}: {received:.1f} frames/s received, lost {lost}, processor load A {cpu_a:.1f} %, "
                  f"B {cpu_b:.1f} %; one frame per {1e6 / received:.2f} us, so 50/s are "
                  f"{50 / received * 100:.3f} % of the bus")
        for board in (a, b):
            command(board, "CRYPTO HW")
        for board in (a, b):
            d = diag(board)
            print(f"  node {board.name}: receive queue overflows {d['ovf']}, hardware overruns {d['hwlost']}, "
                  f"telemetry lines dropped {d['drop']}")
    print("problems: " + ("; ".join(problems) if problems else "none"))
    print(f"{'FAILED' if problems else 'PASSED'}, log: {log_path}")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
