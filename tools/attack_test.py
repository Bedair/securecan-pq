"""Phase 6 test on the two boards: secured link, attacks, fail-safe.

    python tools/attack_test.py --sn-a <ST-LINK SN> --port-a COM15 --sn-b <ST-LINK SN> --port-b COM16

  1. NORMAL and every attack with node B PROTECTED, then with node B UNPROTECTED, 60 s each (--seconds).
  2. Node B restarts alone, node A restarts alone.
  3. Each node is cut off the bus (its CAN transceiver goes to standby) and comes back.
  4. The frames stop while node B is busy with ML-KEM: the fail-safe must still come after 200 ms.

By hand: --cable waits for you to pull and replug the CAN cable; --pedal waits for you to press and
release node A's button, the brake pedal. Leave the pedal alone during the other tests.
Provision the boards first. Flashes both boards. Exit code 0 = passed.
"""
import argparse
import random
import subprocess
import sys
import time

from handshake_test import Board, changes, confirmed, diag
from link_test import ROOT, flash

ATTACKS = ("NORMAL", "SPOOF", "REPLAY", "TAMPER", "HS_REPLAY")
REASON = {"SPOOF": "bad_tag", "REPLAY": "stale", "TAMPER": "bad_tag", "HS_REPLAY": "bad_tag"}
# The boards report their counters every 250 ms, each at its own moment. Node A sends up to 13 frames
# in that time, so the two totals can differ by that much. The freshness counters are judged exactly.
SNAPSHOT_FRAMES = 13
REASONS = ("bad_tag", "stale", "far", "no_sess")
FAIL_SAFE_MS = 200


def command(board, text):
    board.send(text)
    if board.wait("cli", 2, lambda m: m["ok"] == 1) is None:
        sys.exit(f"node {board.name} did not accept {text}")


def collect(boards, seconds):
    """Everything both boards say in this time."""
    messages = {b.name: [] for b in boards}
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        for b in boards:
            b.read()
            messages[b.name] += b.messages
            b.messages.clear()
        time.sleep(0.01)
    return messages


def counters(boards):
    """The latest counters once nothing is on its way any more."""
    messages = collect(boards, 0.8)
    return {name: [m for m in found if m["t"] == "stat"][-1] for name, found in messages.items()}


def restarts_and_gaps(frames):
    """Every counter must be accepted exactly once and in order; a new session starts again at 0."""
    restarts = gaps = 0
    for before, after in zip(frames, frames[1:]):
        if after["ctr"] == 0:
            restarts += 1
        elif after["ctr"] != before["ctr"] + 1:
            gaps += 1
    return restarts, gaps


def run_attack(a, b, attack, protection, seconds, problems):
    command(b, f"MODE {protection}")
    before = counters((a, b))
    a.send(f"MODE {attack}")
    seen = collect((a, b), seconds)
    a.send("MODE NORMAL")
    tail = collect((a, b), 0.5)
    after = counters((a, b))

    delta_a = {k: after["A"][k] - before["A"][k] for k in ("sent", "atk", "atk_hs")}
    delta_b = {k: after["B"][k] - before["B"][k] for k in REASONS + ("acc", "acted_bad", "fs_count", "lost")}
    rejected = sum(delta_b[k] for k in REASONS)
    rx = [m for m in seen["B"] + tail["B"] if m["t"] == "rx"]
    accepted = [m for m in rx if m["ok"] == 1]
    restarts, gaps = restarts_and_gaps(accepted)
    hs = [m["state"] for m in seen["B"] + tail["B"] if m["t"] == "hs"]
    accepted_attacks = sum(1 for m in accepted if m["spd"] >= 1000)
    acted = delta_b["acted_bad"]
    # Brake light: what the attack should show, and what it did show.
    phantom = sum(1 for m in rx if m["ok"] == 0 and m["act"] == 1 and m["brk"] == 1)
    braking = delta_a["atk"] if protection == "UNPROTECTED" and attack in ("SPOOF", "TAMPER") else 0

    where = f"{attack}, {protection}"
    print(f"  {where:<24} attack frames {delta_a['atk']:4d}, rejected {rejected:4d}, "
          f"acted on {acted:4d}, false braking {phantom:4d} | legitimate accepted {len(accepted):5d}, "
          f"missing or repeated {gaps}"
          + (f" | handshake replays {delta_a['atk_hs']}, refused {hs.count('BAD_CONFIRM')}"
             if attack == "HS_REPLAY" else ""), flush=True)

    def check(ok, text):
        if not ok:
            problems.append(f"{where}: {text}")

    least = 0 if attack == "NORMAL" else seconds * 10 * (10 / 13 if attack == "HS_REPLAY" else 1) * 0.85
    check(delta_a["atk"] >= least, f"only {delta_a['atk']} attack frames")
    check(rejected == delta_a["atk"], f"{rejected} of {delta_a['atk']} attack frames rejected")
    check(rejected == (delta_b[REASON[attack]] if attack in REASON else 0), f"unexpected reasons {delta_b}")
    check(accepted_attacks == 0, f"{accepted_attacks} attack frames accepted")
    check(abs(delta_a["sent"] - delta_b["acc"]) <= SNAPSHOT_FRAMES,
          f"{delta_a['sent']} legitimate frames sent, {delta_b['acc']} accepted")
    check(gaps == 0, f"{gaps} gaps in the accepted counters")
    check(delta_b["lost"] == 0, f"node B misses {delta_b['lost']} frames")
    check(delta_b["fs_count"] == 0, "fail-safe triggered")
    check(acted == (0 if protection == "PROTECTED" else delta_a["atk"]), f"{acted} attack frames acted on")
    check(phantom == braking, f"{phantom} times false braking instead of {braking}")
    check(not any(m["brk"] for m in accepted), "the brake pedal was pressed during the test")
    if attack == "HS_REPLAY":
        check(delta_a["atk_hs"] > 0 and hs.count("BAD_CONFIRM") == delta_a["atk_hs"], f"handshakes {hs}")
        check(hs.count("CONFIRMED") == restarts, "a replayed handshake was confirmed")
    else:
        check(not hs and restarts == 0, "unexpected handshake")


def reset(sn):
    subprocess.run(["STM32_Programmer_CLI", "-c", "port=SWD", f"sn={sn}", "mode=HOTPLUG", "-rst"],
                   capture_output=True, check=True)


def test_restart(a, b, args, problems):
    """The interval lets node A's limit on answering REQUEST run out, so each restart is the first."""
    for name, board, sn in (("B", b, args.sn_b), ("A", a, args.sn_a)):
        times = []
        for i in range(3):
            collect((a, b), 10.5 if name == "B" else 0.5)
            reset(sn)
            up = board.wait("boot", 3)
            back = b.wait("fs", 3, lambda m: m["on"] == 0) if name == "B" else a.wait("hs", 3, confirmed)
            if up is None or back is None:
                problems.append(f"restart {i + 1} of node {name}: no new session")
                continue
            times.append(back["gap_us"] / 1000 if name == "B" else back["up_ms"])
        if times:
            print(f"  node {name} restarted {len(times)} times: secured again after "
                  f"{', '.join(f'{t:.0f}' for t in times)} ms", flush=True)


def judge_loss(b, wait_off, wait_on, what, problems):
    """One loss of the bus: returns (gap at which the fail-safe came, the message when it ended)."""
    on = b.wait("fs", wait_off, lambda m: m["on"] == 1)
    if on is None:
        problems.append(f"{what}: no fail-safe")
        return None, None
    if on["why"] != "TIMEOUT" or on["gap_us"] > FAIL_SAFE_MS * 1000 + 1000:
        problems.append(f"{what}: fail-safe {on['why']} after {on['gap_us']} us")
    off = b.wait("fs", wait_on, lambda m: m["on"] == 0)
    if off is None:
        problems.append(f"{what}: no recovery")
    return on["gap_us"] / 1000, off


def test_cut(a, b, problems):
    """The long cut lasts for more than 4096 frame periods (82 s): node B's window must still fit."""
    for board in (a, b):
        gaps, back = [], []
        before = diag(board)
        for ms in (1000, 3000, 3000, 3000, 90000):
            collect((a, b), 0.5)
            board.send(f"CUT {ms}")
            gap, off = judge_loss(b, 2, ms / 1000 + 5, f"node {board.name} cut off for {ms} ms", problems)
            if off is not None:
                gaps.append(gap)
                back.append(off["gap_us"] / 1000 - ms)
        if gaps:
            print(f"  node {board.name} cut off {len(gaps)} times, the longest for 90 s: fail-safe at most "
                  f"{max(gaps):.1f} ms after the last valid frame; secured again at most {max(back):.0f} ms "
                  f"after the end; went bus-off {diag(board)['boff'] - before['boff']} times", flush=True)


def test_busy(a, b, trials, problems):
    """Node A stops its frames, and a handshake is started so that node B is calculating when the 200 ms
    are over. Random delays, so the calculation is hit at every point."""
    tripped, seen = [], []
    for i in range(trials):
        a.clear()
        b.clear()
        a.send("HOLD 450")
        time.sleep(random.uniform(0.065, 0.2))
        a.send("REKEY")
        on = b.wait("fs", 1, lambda m: m["on"] == 1)
        off = b.wait("fs", 1, lambda m: m["on"] == 0)
        if on is None or off is None:
            problems.append(f"busy trial {i + 1}: {'no fail-safe' if on is None else 'no recovery'}")
            continue
        tripped.append(on["gap_us"] / 1000)
        seen.append(on["seen_us"] / 1000)
    late = [s for s in seen if s > FAIL_SAFE_MS + 1]
    print(f"  {len(tripped)} times: safe output {min(tripped):.3f} to {max(tripped):.3f} ms after the last "
          f"valid frame arrived\n  the main loop was busy in {len(late)} of them and noticed only after up "
          f"to {max(seen):.3f} ms", flush=True)
    if max(tripped) > FAIL_SAFE_MS + 0.1:
        problems.append(f"fail-safe after {max(tripped):.3f} ms")
    if len(late) < trials // 10:
        problems.append(f"node B was busy in only {len(late)} trials: this proves little")


def test_cable(a, b, problems):
    before = {x.name: diag(x) for x in (a, b)}
    print("Pull the CAN cable now, wait a few seconds, and plug it in again (60 s).", flush=True)
    gap, off = judge_loss(b, 60, 60, "cable", problems)
    if off is not None:
        print(f"  fail-safe {gap:.1f} ms after the last valid frame; "
              f"back after {off['gap_us'] / 1e6:.1f} s without the bus")
    collect((a, b), 1)
    for x in (a, b):
        after = diag(x)
        print(f"  node {x.name}: bus errors {after['err'] - before[x.name]['err']}, "
              f"bus-off {after['boff'] - before[x.name]['boff']} times, "
              f"error counters now {after['tec']}/{after['rec']}")


def test_pedal(a, b, problems):
    """The pedal must reach node B in signed frames, and must no longer change node A's mode."""
    for down, text in ((1, "Press and hold node A's button now (30 s). LD1 on node B must go on."),
                       (0, "Release it now (30 s). LD1 on node B must go off.")):
        print(text, flush=True)
        frame = b.wait("rx", 30, lambda m: m["ok"] == 1 and m["brk"] == down)
        light = b.wait("stat", 2, lambda m: m["brk"] == down and m["fs"] == 0)
        if frame is None or light is None:
            problems.append(f"pedal {'pressed' if down else 'released'}: not seen by node B")
            return
    stat = a.wait("stat", 2, lambda m: m["brk"] == 0)
    if stat is None or stat["mode"] != "NORMAL":
        problems.append("the pedal changed node A's mode")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    for name in ("a", "b"):
        parser.add_argument(f"--sn-{name}", required=True)
        parser.add_argument(f"--port-{name}", required=True)
    parser.add_argument("--seconds", type=int, default=60)
    parser.add_argument("--cable", action="store_true")
    parser.add_argument("--pedal", action="store_true")
    parser.add_argument("--only", choices=("attacks", "restart", "cut", "busy"))
    args = parser.parse_args()

    log_path = ROOT / "captures" / time.strftime("attack_%Y%m%d_%H%M%S.txt")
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
            problems.append("no handshake after start-up; are both boards provisioned?")
        elif args.cable or args.pedal:
            collect((a, b), 0.5)
            if args.pedal:
                test_pedal(a, b, problems)
            if args.cable:
                test_cable(a, b, problems)
        else:
            collect((a, b), 0.5)
            if args.only in (None, "attacks"):
                print(f"1. attacks, {args.seconds} s each")
                before = {x.name: diag(x) for x in (a, b)}
                for protection in ("PROTECTED", "UNPROTECTED"):
                    for attack in ATTACKS:
                        run_attack(a, b, attack, protection, args.seconds, problems)
                command(b, "MODE PROTECTED")
                for x in (a, b):
                    now, changed = changes(x, before[x.name])
                    print(f"  node {x.name}: peak stack {now['stack']} bytes, "
                          f"bus errors {now['err'] - before[x.name]['err']}")
                    problems += changed
            if args.only in (None, "restart"):
                print("2. restarts")
                test_restart(a, b, args, problems)
            if args.only in (None, "cut"):
                print("3. node cut off the bus")
                collect((a, b), 0.5)
                test_cut(a, b, problems)
            if args.only in (None, "busy"):
                print("4. frames stop while node B is busy")
                collect((a, b), 0.5)
                test_busy(a, b, 100, problems)
    print("problems: " + ("; ".join(problems) if problems else "none"))
    print(f"{'FAILED' if problems else 'PASSED'}, log: {log_path}")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
