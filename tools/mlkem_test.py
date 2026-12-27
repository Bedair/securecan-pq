"""Phase 11 test: ML-KEM with XKCP's Keccak against portable C on one board (firmware/app/mlkem_main.c).

    python tools/mlkem_test.py --node A --sn <ST-LINK SN> --port COM15 [--runs 10000]
                               [--parts vectors,time,bench,random]

    vectors  the library's 100 official KATs, and all ML-KEM-768 cases of NIST ACVP and Wycheproof in tests/vectors
             (tools/mlkem_vectors.py)
    time     does the time depend on secret data? Measured without interrupts
    bench    key generation, encapsulation, decapsulation: 100 runs each, and peak stack
    random   --runs random keys, each with a genuine and a wrong ciphertext: both backends must agree on everything

Every vector goes to both backends. Run tests/run.sh in WSL first: it builds the KAT generator. Keys, log and trust
anchor on the board stay as they are. At the end, also after a failure or Ctrl+C, the node gets its bootloader and the
firmware of the last build again. Needs pyserial and STM32_Programmer_CLI on PATH. Exit code 0 = passed.
"""
import argparse
import json
import struct
import sys
import time
import zlib

import serial

from crypto_test import ROOT, official_kats, restore
from mlkem_vectors import SUITES, run_suite
from stlink import write

PROGRAM = ROOT / "firmware" / "build" / "mlkem_test.elf"
PROBES = 4
MHZ = 144


def kat_requests():
    for seed, m, ek, dk, ct, ss in official_kats():
        yield "KAT", b"K" + seed + ek + dk
        yield "KAT", b"E" + ek + m + ct + ss
        yield "KAT", b"D" + dk + ct + ss


class Board:
    def __init__(self, port, log):
        self.port, self.log, self.pending = port, log, b""

    def lines(self, seconds, until):
        """All messages up to the one of the type until; none means that it did not come."""
        messages, deadline = [], time.monotonic() + seconds
        while time.monotonic() < deadline:
            data = self.port.read(max(1, self.port.in_waiting))
            *complete, self.pending = (self.pending + data).split(b"\n")
            for raw in complete:
                text = raw.decode("ascii", "replace").strip()
                self.log.write(f"{time.time():.3f} {text}\n")
                try:  # the first line can follow a piece of the previous program's last one
                    message = json.loads(text[max(0, text.rfind('{"n":')):])
                except ValueError:
                    continue
                if message.get("n") != "M":
                    continue  # left over from the previous program
                messages.append(message)
                if message["t"] == until:
                    return messages
        return []

    def ask(self, body, seconds=3):
        self.port.write(body + struct.pack("<I", zlib.crc32(body)))
        return self.lines(seconds, "done")


def test_vectors(board):
    def check(request):
        answer = board.ask(request)
        if not answer or answer[-1]["op"] != chr(request[0]):
            return None
        return answer[-1]["ok"] == 1

    problems = run_suite("official KATs", kat_requests(), 3 * 100, check)
    for name, requests, total in SUITES:
        problems += run_suite(name, requests(), total, check)
    return problems


def test_time(board):
    answer = board.ask(b"T", 120)
    spans = [m for m in answer if m["t"] == "time"]
    for m in spans:
        same = "always the same" if m["min"] == m["max"] else f"{m['max'] - m['min']} cycles apart"
        print(f"  {m['backend']:9} {m['what']:30} {m['runs']:5} runs: {m['min']} to {m['max']} cycles, {same}")
    if not answer or answer[-1]["ok"] != 1 or len(spans) != PROBES + 8:
        return ["the time measurement failed"]
    return [f"the time of {m['backend']} {m['what']} differs" for m in spans if m["min"] != m["max"]]


def test_bench(board):
    answer = board.ask(b"B", 30)
    benches = {(m["backend"], m["name"]): m for m in answer if m["t"] == "bench"}
    if not answer or answer[-1]["ok"] != 1 or len(benches) != 6:
        return ["the benchmarks failed"]
    print(f"  {'':10}{'portable: median / max':>28}{'XKCP: median / max':>28}{'faster':>8}   peak stack")
    for name in ("keypair", "encaps", "decaps"):
        p, f = benches["portable", name], benches["xkcp", name]
        cells = [f"{b['median'] / MHZ / 1000:.2f} / {b['max'] / MHZ / 1000:.2f} ms ({b['median']})" for b in (p, f)]
        print(f"  {name:10}{cells[0]:>28}{cells[1]:>28}{p['median'] / f['median']:7.2f}x   {p['stack']} / {f['stack']} bytes")
    return []


def test_random(board, runs):
    answer = board.ask(b"R" + struct.pack("<I", runs), 10 + runs * 0.15)
    last = [m for m in answer if m["t"] == "random"][-1:]
    print(f"  {last[0]['runs'] if last else 0} random runs, {last[0]['failed'] if last else '?'} differences")
    ok = last and last[0]["runs"] == runs and last[0]["failed"] == 0 and answer[-1]["ok"] == 1
    return [] if ok else [f"random runs: {last}"]


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    parser.add_argument("--node", required=True, choices=("A", "B"))
    parser.add_argument("--sn", required=True)
    parser.add_argument("--port", required=True)
    parser.add_argument("--runs", type=int, default=10000)
    parser.add_argument("--parts", default="vectors,time,bench,random")
    args = parser.parse_args()
    parts = args.parts.split(",")
    tests = {"vectors": lambda: test_vectors(board), "time": lambda: test_time(board),
             "bench": lambda: test_bench(board), "random": lambda: test_random(board, args.runs)}
    if not set(parts) <= set(tests):
        parser.error("unknown part")

    log_path = ROOT / "captures" / time.strftime(f"mlkem_{args.node}_%Y%m%d_%H%M%S.txt")
    log_path.parent.mkdir(exist_ok=True)
    problems, restored = [], []
    with serial.Serial(args.port, 921600, timeout=0.01) as port, \
            open(log_path, "w", encoding="ascii", errors="replace") as log:
        board = Board(port, log)
        try:
            write(args.sn, PROGRAM)
            start = board.lines(5, "start")
            if not start or start[-1]["init"] != 1 or start[-1]["hz"] != MHZ * 1000000:
                problems.append(f"the program did not start: {start}")
            for part in parts if not problems else []:
                print(part, flush=True)
                problems += tests[part]()
        finally:
            restored = restore(args.node, args.sn, port, log)
    problems += restored
    print("\n" + ("\n".join(problems) if problems else "no problems"))
    print(f"{'FAILED' if problems else 'PASSED'}, log: {log_path}")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
