"""Phase 3 crypto test on one board: flash the test program and the official KATs, judge the output.

    python tools/crypto_test.py --sn <ST-LINK SN> --port COM15

The KATs are the 100 of mlkem-native's own generator, which tests/run.sh builds in WSL (run that
first). They are used only if their SHA-256 matches the one published in the library's META.yml.
Needs pyserial and STM32_Programmer_CLI on PATH. Exit code 0 = passed.
"""
import argparse
import hashlib
import json
import re
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import serial

ROOT = Path(__file__).resolve().parent.parent
PROGRAM = ROOT / "firmware" / "build" / "crypto_test.elf"
META = ROOT / "firmware" / "third_party" / "mlkem-native" / "META.yml"
KAT_ADDRESS = "0x08020000"  # KATS in firmware/app/crypto_main.c
KAT_COUNT = 100
# Checks per test: a test that silently skips some must not pass.
TESTS = {"trng": 8, "sha256": 1663, "hkdf": 7, "cmac_sw": 29, "cmac_hw": 29, "cmac_match": 261,
         "mlkem": 11, "mlkem_kat": 2 * KAT_COUNT}
BENCHES = ("nothing", "mlkem_encaps", "mlkem_decaps", "transcript_hash", "hkdf",
           "cmac_hw_sign", "cmac_hw_verify", "cmac_sw_sign", "cmac_sw_verify")
STACKS = ("mlkem_encaps", "mlkem_decaps")


def make_kat_file():
    """The verified KATs in the layout of kat_file_t."""
    output = subprocess.run(["wsl", "-e", "tests/build/mlkem/mlkem_gen_kat"], cwd=ROOT,
                            capture_output=True)
    if output.returncode != 0 or not output.stdout:
        sys.exit("The KAT generator did not run. Build it with tests/run.sh in WSL.")
    published = re.search(r"name: ML-KEM-768\n.*?kat-sha256: ([0-9a-f]{64})", META.read_text(), re.S)[1]
    if hashlib.sha256(output.stdout).hexdigest() != published:
        sys.exit("The KATs do not match the hash in META.yml.")
    fields = re.findall(r"^(\w+) = ([0-9a-f]+)$", output.stdout.decode("ascii"), re.M)
    assert [name for name, _ in fields] == ["pk", "sk", "ct", "ss"] * KAT_COUNT

    # The generator does not print the encapsulation's randomness: derive it as gen_KAT.c does.
    coins = hashlib.shake_256(bytes(range(32, 96))).digest(96)
    records = b""
    for i in range(KAT_COUNT):
        coins = hashlib.shake_256(coins).digest(96)
        pk, sk, ct, ss = (bytes.fromhex(value) for _, value in fields[4 * i:4 * i + 4])
        assert sk[1152:1152 + 1184] == pk
        records += sk + coins[64:] + ct + ss
    return struct.pack("<8sII", b"MLKEMKAT", KAT_COUNT, len(records) // KAT_COUNT) + records


def flash(sn, *arguments):
    result = subprocess.run(["STM32_Programmer_CLI", "-c", "port=SWD", f"sn={sn}", *arguments],
                            capture_output=True, text=True)
    if result.returncode != 0 or "verified successfully" not in result.stdout:
        sys.exit(f"Flashing failed:\n{result.stdout}{result.stderr}")


def capture(port, log, seconds):
    """All messages of the run that starts with the last reset."""
    messages, pending, deadline = [], b"", time.monotonic() + seconds
    while time.monotonic() < deadline:
        *lines, pending = (pending + port.read(65536)).split(b"\n")
        for raw in lines:
            text = raw.decode("ascii", "replace").strip()
            log.write(f"{time.time():.3f} {text}\n")
            try:
                message = json.loads(text)
            except ValueError:
                message = {"t": "garbled"}
            if message.get("t") == "start":
                messages = []
            messages.append(message)
            if message.get("t") == "end":
                return messages
        time.sleep(0.02)
    return messages


def judge(messages):
    problems = []
    kinds = [m.get("t") for m in messages]
    if kinds[:1] != ["start"] or kinds[-1:] != ["end"] or "garbled" in kinds:
        problems.append("the output is incomplete")
    else:
        if messages[0]["init"] != 1:
            problems.append("a crypto block did not start")
        if messages[-1]["pass"] != 1 or messages[-1]["drop"] != 0:
            problems.append("the program reports a failure")
    tests = {m["name"]: m for m in messages if m.get("t") == "test"}
    for name, count in TESTS.items():
        r = tests.get(name)
        if r is None or r["run"] != count or r["failed"] != 0:
            problems.append(f"test {name}: {r or 'missing'}, expected {count} checks")
    benches = {m["name"]: m for m in messages if m.get("t") == "bench"}
    problems += [f"benchmark {n}: {benches.get(n, 'missing')}" for n in BENCHES
                 if benches.get(n, {}).get("ok") != 1]
    stacks = {m["name"]: m["bytes"] for m in messages if m.get("t") == "stack"}
    problems += [f"stack {n} missing" for n in STACKS if n not in stacks]

    for name, r in tests.items():
        print(f"{name:16} {r['run'] - r['failed']} of {r['run']} checks passed")
    mhz = messages[0].get("hz", 0) / 1e6 if messages else 0
    if mhz:
        print(f"\n{'cycles at ' + format(mhz, 'g') + ' MHz':16} {'median':>9} {'min':>9} {'max':>9} {'median us':>10}")
        for name, b in benches.items():
            print(f"{name:16} {b['median']:9} {b['min']:9} {b['max']:9} {b['median'] / mhz:10.2f}")
    for name, size in stacks.items():
        print(f"peak stack {name}: {size} bytes")
    return problems


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    parser.add_argument("--sn", required=True)
    parser.add_argument("--port", required=True)
    args = parser.parse_args()

    with tempfile.TemporaryDirectory() as folder:
        kat_path = Path(folder) / "kats.bin"
        kat_path.write_bytes(make_kat_file())
        flash(args.sn, "-w", str(kat_path), KAT_ADDRESS, "-v")
    log_path = ROOT / "captures" / time.strftime("crypto_%Y%m%d_%H%M%S.txt")
    log_path.parent.mkdir(exist_ok=True)
    with serial.Serial(args.port, 921600, timeout=0) as port, \
            open(log_path, "w", encoding="ascii", errors="replace") as log:
        flash(args.sn, "-w", str(PROGRAM), "-v", "-rst")
        messages = capture(port, log, 60)

    problems = judge(messages)
    print("\n" + ("\n".join(problems) if problems else "no problems"))
    print(f"{'FAILED' if problems else 'PASSED'}, log: {log_path}")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
