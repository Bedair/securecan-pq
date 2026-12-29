"""Phase 9 test: key rotation on the boards, wrong certificates, and restarts of node B in the middle.

    python tools/rotate_test.py [--port-a COM15] [--port-b COM16] [--rotations 20] [--resets 50]
                                [--write-resets 20] [--seed 1]

Both boards must run securecan_a.elf and securecan_b.elf, provisioned and connected. Node B restarts itself with its
independent watchdog, which waits for nothing, not even for a flash write. Uses one LMS signature per rotation (the
key has 32768). Exit code 0 = passed.

Node A answers REQUEST less and less often if they keep coming, until none has come for 10 s. The test waits that long
between two restarts, so that node B always comes back without help. 50 restarts at any time take about 11 minutes,
20 more while node B writes the new key set about 5.
"""
import argparse
import random
import statistics
import sys
import time

from lms_signer import ROOT, SignerError
from rotate import RotationError, Rotator, SerialLink

EXPECTED = {"FORGED": "BAD_SIGNATURE", "REPLAYED": "OLD_VERSION", "WRONG_NODE": "WRONG_NODE"}
COUNTERS = {"FORGED": "bad_sig", "REPLAYED": "old_ver", "WRONG_NODE": "wrong_node"}
MHZ = 144
WRITE_AT_MS = 59  # node B: from the RESET command, sent at its verdict on the certificate, to the start of writing (measured)
QUIET_S = 10.5  # HS_REQUEST_QUIET_US in lib/handshake, and a little more


class Restarted(Exception):
    pass


class Watch:
    """The latest message of each kind, and what happened since the last reset of the counters."""

    def __init__(self, link):
        self.link = link
        self.latest = {}
        self.events = []
        self.boots = []
        self.stop_at_boot = False
        link.listeners.append(self.listen)

    def listen(self, m):
        now = time.perf_counter()
        self.latest[(m["n"], m["t"])] = m | {"at": now}
        if m["t"] in ("rot", "fs", "hs"):
            self.events.append(m | {"at": now})
        if m["t"] == "boot":
            self.boots.append(m)
            if self.stop_at_boot:
                raise Restarted

    def run(self, seconds, until=lambda: False):
        end = time.perf_counter() + seconds
        while time.perf_counter() < end:
            self.link.read()
            if until():
                return True
            time.sleep(0.002)
        return False

    def get(self, node, kind, key):
        return self.latest.get((node, kind), {}).get(key)

    def fresh(self, node, kind, since):
        return self.latest.get((node, kind), {"at": 0})["at"] > since

    def diagnose(self):
        """The STATS answers of both nodes; each covers the time since the one before."""
        since = time.perf_counter()
        for node in "AB":
            self.link.send(node, "STATS")
        if not self.run(2, lambda: all(self.fresh(n, "diag", since) for n in "AB")):
            raise RotationError("no answer to STATS")
        return {n: self.latest[(n, "diag")] for n in "AB"}

    def reset_counters(self):
        for node in "AB":
            self.link.send(node, "RESET_STATS")
        self.run(0.6)
        self.events.clear()

    def losses(self):
        """Frames that did not arrive or were refused, and fail-safes, since the last reset of the counters."""
        since = time.perf_counter()
        self.run(2, lambda: self.fresh("B", "stat", since))
        s = self.latest[("B", "stat")]
        return {k: s[k] for k in ("lost", "bad_tag", "stale", "far", "no_sess", "fs_count")}, s["acc"]

    def settled(self, since):
        """Both nodes: a session, one key set, the same versions, no rotation."""
        keys = [self.latest.get((n, "keys"), {"at": 0}) for n in "AB"]
        return (all(k["at"] > since and k["sets"] == 1 and k["busy"] == 0 for k in keys)
                and (keys[0]["va"], keys[0]["vb"]) == (keys[1]["va"], keys[1]["vb"])
                and all(self.fresh(n, "sys", since) and self.get(n, "sys", "hs") == "CONFIRMED" for n in "AB"))


def show(name, values, unit="ms"):
    print(f"  {name:<44} median {statistics.median(values):8.2f}, max {max(values):8.2f} {unit}")


def test_rotations(rotator, watch, count, problems):
    print(f"rotation of B, of A, then {count} more:")
    watch.reset_counters()
    first = dict(watch.latest[("A", "keys")])
    results = []
    for i in range(2 + count):
        node = "BA"[i % 2]
        results.append((node, rotator.rotate(node)))
    since = time.perf_counter()
    if not watch.run(4, lambda: watch.settled(since)):
        problems.append("the nodes do not agree after the rotations")
    versions = [watch.get("A", "keys", k) for k in ("va", "vb")]
    if versions[0] <= first["va"] or versions[1] <= first["vb"]:
        problems.append(f"versions {versions} after {first}")
    events = watch.events
    if any(e["t"] == "rot" and e["state"] == "FAILED" for e in events):
        problems.append("a rotation failed")
    losses, accepted = watch.losses()
    print(f"  {len(results)} done, versions {versions}; {accepted} frames accepted, losses {losses}")
    if any(losses.values()) or any(e["t"] == "fs" for e in events) or accepted < 100:
        problems.append(f"frames lost during the rotations: {losses}")

    show("whole rotation, as the PC sees it", [r["total_ms"] for _, r in results])
    show("  of it signing on the PC", [r["pc_ms"] for _, r in results])
    for node in "AB":
        own = [r[node] for target, r in results if target == node]
        both = [r[node] for _, r in results]
        show(f"new keys made by node {node}", [m["keygen_cyc"] / MHZ / 1000 for m in own])
        show(f"certificate check, node {node}", [m["verify_cyc"] / MHZ / 1000 for m in both])
        show(f"new key set written by node {node}", [m["commit_us"] / 1000 for m in both])
        show(f"node {node}: from ROTATE to SETTLED", [m["total_us"] / 1000 for m in both])


def test_attacks(rotator, watch, problems):
    print("wrong certificates, 3 of each:")
    watch.reset_counters()
    before = [watch.get("A", "keys", k) for k in ("va", "vb")]
    sessions = [watch.get(n, "sys", "sess") for n in "AB"]
    for kind, expected in EXPECTED.items():
        for _ in range(3):
            verdicts = rotator.attack(kind)
            if verdicts != {"A": expected, "B": expected}:
                problems.append(f"{kind}: {verdicts}")
        print(f"  {kind:<11} {verdicts}")
    since = time.perf_counter()
    watch.run(3, lambda: watch.settled(since))
    for node in "AB":
        k = watch.latest[(node, "keys")]
        counted = {kind: k[key] for kind, key in COUNTERS.items()}
        if set(counted.values()) != {3} or k["cert_ok"] != 0 or [k["va"], k["vb"]] != before:
            problems.append(f"node {node} after the attacks: {k}")
    if [watch.get(n, "sys", "sess") for n in "AB"] != sessions:
        problems.append("an attack changed the session")
    losses, accepted = watch.losses()
    print(f"  counted: {counted}; {accepted} frames accepted, losses {losses}")
    if any(losses.values()):
        problems.append(f"frames lost during the attacks: {losses}")


def test_timing(rotator, watch, problems):
    """Does a rotation hold up reception or the fail-safe?"""
    print("longest pass of the main loop:")
    for name, action in (("a wrong certificate, so only the LMS check", lambda: rotator.attack("FORGED")),
                         ("a rotation of B", lambda: rotator.rotate("B")), ("a rotation of A", lambda: rotator.rotate("A"))):
        rotator.read_versions()
        before = watch.diagnose()
        action()
        d = watch.diagnose()
        print(f"  {name:<44} A {d['A']['pass_us'] / 1000:.2f} ms, B {d['B']['pass_us'] / 1000:.2f} ms; "
              f"peak stack since the start {d['A']['stack']} and {d['B']['stack']} bytes")
        if any(d[n][key] != before[n][key] for n in "AB" for key in ("err", "ovf", "hwlost", "full", "trng")):
            problems.append(f"errors after {name}: {d}")

    for rate in (2000, 2500):
        watch.link.send("A", f"RATE {rate}")
        watch.reset_counters()
        for i in range(6):
            rotator.rotate("BA"[i % 2])
        losses, accepted = watch.losses()
        watch.link.send("A", "RATE 50")
        print(f"  6 rotations with {rate} frames/s asked for: {accepted} frames accepted, losses {losses}")
        if any(losses.values()):
            problems.append(f"frames lost at {rate} frames/s: {losses}")
    watch.run(1)

    print("frames stopped during a rotation, 20 times:")
    gaps = []
    for i in range(20):
        since = time.perf_counter()
        watch.run(4, lambda: watch.settled(since) and not watch.get("B", "stat", "fs"))
        rotator.read_versions()
        watch.events.clear()
        if i % 2:  # the fail-safe is due in the first 200 ms of the rotation ...
            watch.link.send("A", "HOLD 450")
            watch.run(random.random() * 0.2)
        else:  # ... or later, up to and in the handshake
            chunk = 64 * random.randint(0, 18)

            def hold(m, chunk=chunk):
                if m["t"] == "pub" and m["off"] == chunk:
                    watch.link.send("A", "HOLD 450")
            watch.link.listeners.append(hold)
        rotator.rotate("BA"[i // 2 % 2], versions_known=True)
        watch.run(1, lambda: any(e["t"] == "fs" and not e["on"] for e in watch.events))
        del watch.link.listeners[1:]
        gaps += [e["gap_us"] / 1000 for e in watch.events if e["t"] == "fs" and e["on"]]
    print(f"  {len(gaps)} fail-safes, {min(gaps):.3f} to {max(gaps):.3f} ms after the last valid frame")
    if len(gaps) != 20 or max(gaps) > 200.1:
        problems.append(f"fail-safe times during rotations: {gaps}")


def test_resets(rotator, watch, count, length_ms, writing, problems):
    """Restarts at random times from just before ROTATE until after the end, every third one in the last part. Or, with
    writing, in the 19 ms in which node B writes the new set, and the few until the old one is erased."""
    print(f"{count} restarts of node B {'while it writes the new key set' if writing else 'during a rotation'}:")
    slots = {1: 0, 2: 0}
    in_write = 0
    read_errors = []
    phases, back = {}, []
    quiet_since = time.perf_counter()
    done = failed = 0
    for i in range(count):
        target = "BA"[i % 2]
        watch.run(quiet_since + QUIET_S - time.perf_counter())
        since = time.perf_counter()
        if not watch.run(5, lambda: watch.settled(since)):
            problems.append(f"restart {i}: not settled before")
            return
        before = watch.get("A", "keys", "v" + target.lower())
        watch.events.clear()
        watch.boots.clear()
        delay = random.randint(int(length_ms * 0.6), int(length_ms * 0.95)) if i % 3 == 2 else (
            random.randint(1, int(length_ms * 1.1)))
        rotator.read_versions()
        watch.stop_at_boot = True
        if writing:
            delay = WRITE_AT_MS + random.randint(0, 18)

            def reset(m, delay=delay):
                if m["n"] == "B" and m["t"] == "rot" and m["state"] == "CERT" and not watch.boots:
                    watch.link.send("B", f"RESET {delay}")
            watch.link.listeners.insert(0, reset)
        else:
            watch.link.send("B", f"RESET {delay}")
        outcome = "done"
        try:
            rotator.rotate(target, versions_known=True)
            watch.run(3)
        except Restarted:
            outcome = "restarted"
        except (RotationError, SignerError) as error:
            outcome = str(error)
        watch.stop_at_boot = False
        if writing:
            watch.link.listeners.remove(reset)
        if not watch.boots and not watch.run(3, lambda: watch.boots):
            problems.append(f"restart {i}: node B did not restart")
            return
        booted = watch.latest[("B", "boot")]["at"]
        seen = [e["state"] for e in watch.events if e["t"] == "rot" and e["n"] == "B" and e["state"] != "FAILED"]
        phase = seen[-1] if seen else "START"
        phases[phase] = phases.get(phase, 0) + 1
        boot = watch.boots[0]
        # Node A has the new session, so node B had begun to write; but the set it finds is still the old one.
        if boot["v" + target.lower()] == before and any(
                e["t"] == "hs" and e["n"] == "A" and e["state"] == "CONFIRMED" and e["at"] < booted for e in watch.events):
            in_write += 1
        read_errors.append(boot["nmi"])
        slots[boot["sets"]] = slots.get(boot["sets"], 0) + 1
        if boot["keys"] != "OK" or boot["sets"] not in (1, 2):
            problems.append(f"restart {i} after {delay} ms: started with {boot}")
        if not watch.run(10, lambda: watch.settled(booted)):
            problems.append(f"restart {i} after {delay} ms ({outcome}): the nodes do not come back: "
                            f"{watch.latest.get(('A', 'keys'))}, {watch.latest.get(('B', 'keys'))}")
            return
        sessions = [e["at"] for e in watch.events
                    if e["t"] == "hs" and e["n"] == "A" and e["state"] == "CONFIRMED" and e["at"] > booted]
        back.append((sessions[0] - booted) * 1000)
        quiet_since = time.perf_counter()
        if watch.get("A", "keys", "v" + target.lower()) > before:
            done += 1
        else:
            failed += 1
    print(f"  node B always started with a valid key set, and a session with one common set followed")
    print(f"  {done} rotations were completed, {failed} fell back to the old keys")
    print(f"  last step of node B before the restart: {phases}; valid key sets found at the start: {slots}")
    print(f"  {in_write} restarts cut off the writing of the new set")
    fired = [n for n in read_errors if n]
    print(f"  flash read errors (NMI) at the start after {len(fired)} of {len(read_errors)} restarts"
          f"{', ' + str(min(fired)) + ' to ' + str(max(fired)) + ' each' if fired else ''}")
    show("node B running again to new session", back)
    if not done or not failed or (writing and in_write < count // 4):
        problems.append("the restarts did not cover every outcome")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    parser.add_argument("--port-a", default="COM15")
    parser.add_argument("--port-b", default="COM16")
    parser.add_argument("--rotations", type=int, default=20)
    parser.add_argument("--resets", type=int, default=50)
    parser.add_argument("--write-resets", type=int, default=20)
    parser.add_argument("--seed", type=int, default=1)
    args = parser.parse_args()
    random.seed(args.seed)
    problems = []
    log_path = ROOT / "captures" / time.strftime("rotate_%Y%m%d_%H%M%S.txt")
    log_path.parent.mkdir(exist_ok=True)
    with open(log_path, "w", encoding="ascii", errors="replace") as log:
        link = SerialLink(args.port_a, args.port_b, log)
        watch = Watch(link)
        rotator = Rotator(link)
        link.send("A", "MODE NORMAL")
        link.send("B", "MODE PROTECTED")
        try:
            since = time.perf_counter()
            if not watch.run(5, lambda: watch.settled(since)):
                sys.exit("The boards have no session: provision them first.")
            if args.rotations:
                test_rotations(rotator, watch, args.rotations, problems)
                test_attacks(rotator, watch, problems)
                test_timing(rotator, watch, problems)
            for count, writing in ((args.resets, False), (args.write_resets, True)):
                if count and not problems:
                    test_resets(rotator, watch, count, 400, writing, problems)
            if args.resets or args.write_resets:
                watch.reset_counters()
                rotator.rotate("B")
                losses, _ = watch.losses()
                if any(losses.values()):
                    problems.append(f"after the restarts: {losses}")
        except (RotationError, SignerError) as error:
            problems.append(str(error))
    print("problems: " + ("; ".join(problems) if problems else "none"))
    print(f"{'FAILED' if problems else 'PASSED'}, log: {log_path}")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
