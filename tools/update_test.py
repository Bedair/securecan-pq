"""Phase 10 test: firmware updates on the boards, wrong images, restarts in the middle, and an image that fails.

    python tools/update_test.py --part updates|attacks|download|activation|rollback [--port-a COM15] [--port-b COM16]
                                [--count N] [--seed 1]

Node A must run bench_a.bin, the same firmware with a BRAKE command in place of a hand on the button:
    python tools/install.py --sn-a <SN> --sn-b <SN> --image-a bench_a.bin --reset-security
Install securecan_a.bin again afterwards. Boards provisioned and connected.

    updates     B, then A, then --count (10) more of each: frames lost, times, fail-safe, longest pass
    attacks     forged, old, other node's and damaged images; activation without the brake
    download    --count (30) restarts at random times during a download
    activation  --count (20) restarts at random times from the activation to just after the confirmation
    rollback    an image that never confirms itself, on each node: about 2 minutes

A restart comes from the independent watchdog, which waits for nothing, not even for a flash write. Node A answers
REQUEST less and less often if they keep coming, so the test waits 10 s after each restart of node B.
The images of download, activation and rollback raise the security version. Both banks must hold the version of the last
confirmed image after every restart. So it is higher afterwards: install.py --reset-security sets it back.
Uses one LMS signature per new image (the key has 32768). Exit code 0 = passed.
"""
import argparse
import random
import sys
import time

from lms_signer import ROOT, SignerError
from rotate import RotationError, Rotator, SerialLink
from rotate_test import MHZ, QUIET_S, Restarted, Watch, show
from update import DEFAULT_SECURITY, MANIFEST, Package, Refused, UpdateError, Updater, make_package, read_image

IMAGES = {"A": "bench_a.bin", "B": "securecan_b.bin"}
EXPECTED = {"FORGED": "BAD_SIGNATURE", "ROLLBACK": "ROLLBACK", "WRONG_NODE": "WRONG_NODE"}
COUNTERS = {"FORGED": "bad_sig", "ROLLBACK": "rollback", "WRONG_NODE": "wrong_node"}
TRIAL_S = 40  # boot_main.c


class Bench:
    def __init__(self, link):
        self.link = link
        self.watch = Watch(link)
        self.updater = Updater(link)
        self.confirmations = []
        link.listeners.append(self.listen)
        self.problems = []
        self.watch.run(5)  # node A may still wait for an answer that a restart in the previous part cut off
        self.brake(True)

    def listen(self, m):
        if m["t"] == "upd" and m["state"] in ("CONFIRMED", "COMPLETE"):
            self.confirmations.append(m)

    def brake(self, on):
        """Node A forgets it with every restart."""
        self.link.send("A", f"BRAKE {int(on)}")
        since = time.perf_counter()
        ok = self.watch.run(3, lambda: self.watch.fresh("B", "stat", since) and self.watch.fresh("A", "stat", since)
                            and self.watch.get("A", "stat", "brk") == int(on)
                            and self.watch.get("B", "stat", "brk") == int(on))
        if not ok:
            raise UpdateError("node B does not see the brake: does node A run bench_a.bin?")

    def settled(self, since):
        w = self.watch
        return w.settled(since) and all(w.fresh(n, "fw", since) and w.get(n, "fw", "conf") == 1 for n in "AB")

    def settle(self, what, seconds=12):
        since = time.perf_counter()
        if self.watch.run(seconds, lambda: self.settled(since)):
            return True
        self.problems.append(f"{what}: no session with confirmed images: "
                             f"{[self.watch.latest.get((n, 'fw')) for n in 'AB']}")
        return False

    def package(self, node, raised=0, image=None, save=None):
        """raised: how much the image raises the lowest security version that the node accepts."""
        self.updater.read_firmware()
        running = self.updater.firmware[node]
        return make_package(node, read_image(image or IMAGES[node]), max(DEFAULT_SECURITY, running["least"]) + raised,
                            running["ver"], save)

    def check_logs(self, what, node, least):
        """Both banks must hold the lowest security version, and it must be the one of a confirmed image."""
        f = self.watch.latest[(node, "fw")]
        if not f["log1"] == f["log2"] == f["least"] == least:
            self.problems.append(f"{what}: node {node} should have security version {least} in both banks: {f}")


def test_updates(bench, count):
    w, u = bench.watch, bench.updater
    order = "BA" + "BA" * count
    times, activation, starts = {"A": [], "B": []}, {"A": [], "B": []}, {"A": [], "B": []}
    frames = 0
    for i, node in enumerate(order):
        package = bench.package(node)
        w.reset_counters()
        times[node].append(u.download(node, package))
        losses, accepted = w.losses()
        frames += accepted
        if any(losses.values()) or accepted < 50:
            bench.problems.append(f"update {i} of node {node}: {accepted} frames accepted, losses {losses}")
        w.boots.clear()
        activation[node].append(u.activate(node, package.version))
        if not bench.settle(f"update {i}") or w.get(node, "fw", "ver") != package.version:
            bench.problems.append(f"update {i}: node {node} runs {w.get(node, 'fw', 'ver')}, not {package.version}")
            return
        starts[node] += [b["boot_us"] / 1000 for b in w.boots if b["n"] == node]
        if len(w.boots) != 1 or w.boots[0]["trial"] != 1:
            bench.problems.append(f"update {i}: starts {w.boots}")
        bench.brake(True)
    print(f"{len(order)} updates; {frames} frames accepted during the downloads, "
          f"{'none lost' if not bench.problems else 'see below'}")
    for node in "BA":
        size = len(read_image(IMAGES[node]))
        print(f"node {node}, image of {size} bytes, {len(times[node])} updates:")
        show("request: signature check and erase", [t[0] * 1000 for t in times[node]])
        show("data", [t[1] * 1000 for t in times[node]])
        show("check of the whole image", [t[2] * 1000 for t in times[node]])
        show("whole download", [sum(t) * 1000 for t in times[node]])
        show("activation to confirmed session", [t * 1000 for t in activation[node]])
        show("  of it in the bootloader, two starts", starts[node])
        checks = [m["cyc"] / MHZ / 1000 for m in bench.confirmations if m["n"] == node and m["state"] == "COMPLETE"]
        show("  SHA-256 of the image in the firmware", checks)
    test_during_download(bench)
    test_key_rotation(bench)


def test_key_rotation(bench):
    """An update moves the current key set into the bank that the program runs from: erasing it there after the next
    rotation holds the program up."""
    w, u = bench.watch, bench.updater
    rotator = Rotator(bench.link)
    print("key rotation:")
    for when in ("before", "after", "again after"):
        if when == "after":
            for node in "BA":
                package = bench.package(node)
                u.download(node, package)
                u.activate(node, package.version)
                bench.settle(f"update of node {node}")
                bench.brake(True)
        w.reset_counters()
        w.diagnose()
        rotator.rotate("B")
        since = time.perf_counter()
        w.run(4, lambda: w.settled(since))
        d = w.diagnose()
        losses, _ = w.losses()
        print(f"  {when:<11} an update of both nodes: longest pass A {d['A']['pass_us'] / 1000:.2f} ms, "
              f"B {d['B']['pass_us'] / 1000:.2f} ms; losses {losses}")
        if any(losses.values()):
            bench.problems.append(f"frames lost in a key rotation {when} an update: {losses}")


def test_during_download(bench):
    """Is reception or the fail-safe held up, and does a rekey in the middle do harm?"""
    w, u = bench.watch, bench.updater
    print("longest pass of the main loop, and the fail-safe, during a download:")
    for node in "BA":
        package = bench.package(node)
        w.diagnose()
        u.download(node, package)
        d = w.diagnose()
        print(f"  for node {node}: A {d['A']['pass_us'] / 1000:.2f} ms, B {d['B']['pass_us'] / 1000:.2f} ms; peak stack "
              f"since the start {d['A']['stack']} and {d['B']['stack']} bytes; flash read errors "
              f"{d['A']['nmi']} and {d['B']['nmi']}")
    gaps = []
    for i in range(4):
        node = "BA"[i % 2]
        package = bench.package(node)
        w.events.clear()
        due = [time.perf_counter() + 0.05 + 0.1 * random.random()]

        def hold(m):
            if time.perf_counter() > due[0]:
                due[0] += 0.75 + 0.1 * random.random()
                bench.link.send("A", "HOLD 300")
        bench.link.listeners.append(hold)
        u.download(node, package)
        bench.link.listeners.remove(hold)
        w.run(0.6)
        gaps += [e["gap_us"] / 1000 for e in w.events if e["t"] == "fs" and e["on"]]
    print(f"  frames stopped {len(gaps)} times: fail-safe {min(gaps):.3f} to {max(gaps):.3f} ms after the last valid frame")
    if len(gaps) < 8 or max(gaps) > 200.1:
        bench.problems.append(f"fail-safe times {gaps}")
    for rate in (2000, 50):
        for node in "BA":
            package = bench.package(node)
            bench.link.send("A", f"RATE {rate}")
            w.reset_counters()
            sessions = w.get("B", "sys", "sess")
            sent = [0]

            def rekey(state, **details):
                if state == "SENDING" and details["done"] % 12 == 6:
                    bench.link.send("A", "REKEY")
                    sent[0] += 1
            u.progress = rekey
            u.download(node, package)
            u.progress = lambda state, **details: None
            w.run(0.5)
            losses, accepted = w.losses()
            print(f"  for node {node} with {rate} frames/s asked for and {sent[0]} rekeys: {accepted} frames accepted, "
                  f"{w.get('B', 'sys', 'sess') - sessions} new sessions, losses {losses}")
            if any(losses.values()) or w.get("B", "sys", "sess") <= sessions:
                bench.problems.append(f"download with rekeys at {rate} frames/s: {losses}")
    bench.link.send("A", "RATE 50")


def test_attacks(bench):
    w, u = bench.watch, bench.updater
    u.read_firmware()
    before = {n: (u.firmware[n]["ver"], u.firmware[n]["bank"]) for n in "AB"}
    sessions = [w.get(n, "sys", "sess") for n in "AB"]
    w.reset_counters()
    for kind, expected in EXPECTED.items():
        for _ in range(3):
            verdicts = u.attack(kind)
            if verdicts != {"A": expected, "B": expected}:
                bench.problems.append(f"{kind}: {verdicts}")
        print(f"  {kind:<11} {verdicts}")
    u.read_firmware()
    for node, f in u.firmware.items():
        counted = {kind: f[key] for kind, key in COUNTERS.items()}
        if set(counted.values()) != {3} or f["img_ok"] or f["img_other"]:
            bench.problems.append(f"node {node} counted {f}")
    print(f"  counted: {counted}")

    def expect(what, why, action):
        try:
            action()
            got = "ACCEPTED"
        except Refused as error:
            got = error.why
        print(f"  node {node}: {what:<44} {got}")
        if got != why:
            bench.problems.append(f"{what}: {got}, not {why}")

    for node in "BA":
        package = bench.package(node)
        image = bytearray(package.image)
        place = random.randrange(len(image))
        image[place] ^= 1 << random.randrange(8)
        expect(f"one bit of the image changed, byte {place}", "BAD_IMAGE",
               lambda: u.download(node, Package(package.signed, bytes(image))))
        expect("and activated all the same", "SEQUENCE", lambda: u.activate(node, package.version))
        expect("no signature", "BAD_LENGTH", lambda: u.request(node, b"\x34" + package.signed[:MANIFEST.size]))
        most = package.image[:(len(image) - 1) // 2048 * 2048]
        expect("the last block missing", "SEQUENCE", lambda: u.download(node, Package(package.signed, most)))
        u.download(node, package)
        bench.brake(False)
        expect("activation without the brake", "NOT_STANDSTILL", lambda: u.activate(node, package.version))
        bench.brake(True)
    since = time.perf_counter()
    w.run(3, lambda: bench.settled(since))
    u.read_firmware()
    if {n: (u.firmware[n]["ver"], u.firmware[n]["bank"]) for n in "AB"} != before:
        bench.problems.append("the running image changed")
    if [w.get(n, "sys", "sess") for n in "AB"] != sessions:
        bench.problems.append("an attack changed the session")
    losses, accepted = w.losses()
    print(f"  {accepted} frames accepted, losses {losses}")
    if any(losses.values()):
        bench.problems.append(f"frames lost during the attacks: {losses}")


def test_resets(bench, count, activating):
    """Every other one hits node A, which is also the gateway."""
    w, u = bench.watch, bench.updater
    quiet_since = 0
    outcomes, read_errors, tried = {}, [], 0
    length_ms = 0
    for i in range(count + 1):  # the first one runs through, for its length
        node = "BA"[i % 2] if i else "B"
        w.run(quiet_since + QUIET_S - time.perf_counter())
        if not bench.settle(f"restart {i}, before"):
            return
        if w.get("A", "stat", "brk") != 1:
            bench.brake(True)
        package = bench.package(node, raised=1)
        before, least = u.firmware[node]["ver"], u.firmware[node]["least"]
        if activating:
            u.download(node, package)
        w.boots.clear()
        bench.confirmations.clear()
        began = time.perf_counter()
        delay = random.randint(1, int(length_ms * 1.15)) if i else 0
        try:
            if i:
                bench.link.send(node, f"RESET {delay}")
            if activating:
                u.activate(node, package.version)
            else:
                w.stop_at_boot = True
                u.download(node, package)
            if i:
                w.run(max(0, began + delay / 1000 + 1 - time.perf_counter()))
        except (Restarted, UpdateError):
            pass
        w.stop_at_boot = False
        if not i:
            length_ms = (time.perf_counter() - began) * 1000
            print(f"{count} restarts, 1 to {length_ms * 1.15:.0f} ms after the start of "
                  f"{'the activation' if activating else 'a download'}:")
            quiet_since = time.perf_counter() if activating else 0
            if activating and bench.settle("the first update"):
                bench.check_logs("the first update", node, package.security)
            continue
        if not w.boots and not w.run(3, lambda: w.boots):
            bench.problems.append(f"restart {i} after {delay} ms: node {node} did not restart")
            return
        if not bench.settle(f"restart {i} of node {node} after {delay} ms", 50):
            return
        f = w.latest[(node, "fw")]
        if f["ver"] not in (before, package.version) or (f["ver"] == package.version and not activating):
            bench.problems.append(f"restart {i} after {delay} ms: {f}")
        confirmed = any(m["state"] == "CONFIRMED" for m in bench.confirmations)
        outcome = ("the new image, confirmed" if f["ver"] == package.version else
                   "back to the previous image" if any(b["trial"] for b in w.boots) else "the previous image")
        outcomes[outcome] = outcomes.get(outcome, 0) + 1
        tried += 1
        read_errors += [b["nmi"] + b["boot_nmi"] for b in w.boots]
        # The restart can come between the mark in the flash and the line that reports it: what runs now has the mark.
        if confirmed and f["ver"] != package.version:
            bench.problems.append(f"restart {i}: version {package.version} was confirmed, but {f['ver']} runs")
        bench.check_logs(f"restart {i} after {delay} ms", node, package.security if f["ver"] == package.version else least)
        quiet_since = time.perf_counter() if node == "B" else quiet_since
    print(f"  every image would raise the security version by 1. At the end: "
          f"{', '.join(n + ' ' + str([w.get(n, 'fw', k) for k in ('log1', 'log2')]) for n in 'AB')} in the two banks")
    print(f"  {tried} restarts, each time a valid image and a session afterwards: {outcomes}")
    print(f"  flash read errors handled at {sum(1 for n in read_errors if n)} of {len(read_errors)} starts")
    if activating and len(outcomes) < 2:
        bench.problems.append("the restarts did not cover every outcome")


def test_rollback(bench):
    """An image that works but never confirms itself."""
    w, u = bench.watch, bench.updater
    for node in "BA":
        u.read_firmware()
        before = u.firmware[node]["ver"]
        least = u.firmware[node]["least"]
        package = bench.package(node, 1, f"noconfirm_{node.lower()}.bin", "noconfirm.bin")
        u.download(node, package)
        w.boots.clear()
        try:
            u.activate(node, package.version)
            bench.problems.append(f"node {node}: the test image confirmed itself")
        except UpdateError:
            pass
        ran = w.get(node, "fw", "ver") == package.version and w.get(node, "fw", "conf") == 0
        bench.check_logs("on trial", node, least)
        started = w.latest[(node, "boot")]["at"]
        session = w.get(node, "sys", "hs")
        if not ran or not w.run(TRIAL_S * 1.4, lambda: len(w.boots) == 2):
            bench.problems.append(f"node {node}: starts {w.boots}")
            return
        seconds = w.latest[(node, "boot")]["at"] - started
        back = bench.settle(f"rollback of node {node}") and w.get(node, "fw", "ver") == before
        if not back:
            bench.problems.append(f"node {node} did not go back: {w.latest[(node, 'fw')]}")
        bench.check_logs("after the rollback", node, least)
        print(f"  node {node}: version {package.version} ran on trial with state {session}, was stopped by the watchdog and "
              f"replaced after {seconds:.1f} s; version {w.get(node, 'fw', 'ver')} runs again, confirmed")
        bench.brake(True)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    parser.add_argument("--part", required=True, choices=("updates", "attacks", "download", "activation", "rollback"))
    parser.add_argument("--port-a", default="COM15")
    parser.add_argument("--port-b", default="COM16")
    parser.add_argument("--count", type=int)
    parser.add_argument("--seed", type=int, default=1)
    args = parser.parse_args()
    random.seed(args.seed)
    folder = ROOT / "captures"
    folder.mkdir(exist_ok=True)
    path = folder / f"update_{args.part}_{time.strftime('%Y%m%d_%H%M%S')}.txt"
    problems = []
    with open(path, "w", encoding="ascii") as log:
        try:
            bench = Bench(SerialLink(args.port_a, args.port_b, log))
            problems = bench.problems
            count = args.count or {"updates": 10, "download": 30, "activation": 20}.get(args.part, 0)
            {"updates": lambda: test_updates(bench, count), "attacks": lambda: test_attacks(bench),
             "download": lambda: test_resets(bench, count, False), "activation": lambda: test_resets(bench, count, True),
             "rollback": lambda: test_rollback(bench)}[args.part]()
        except (UpdateError, RotationError, SignerError) as error:
            problems.append(f"{type(error).__name__}: {error}")
    print("problems:", "; ".join(problems) or "none")
    print("FAILED" if problems else "PASSED", f"log: {path}", sep=", ")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
