"""Makes the nodes' static ML-KEM-768 keys and writes them to the boards.

    python tools/provision.py --port-a COM15 --port-b COM16

The keys are made once, in keys/ (never committed), by tools/keygen, which is built and run in WSL.
Existing keys are used again; to replace them, delete keys/ first and provision both boards.
Both boards must run securecan_a.elf and securecan_b.elf. Give one port to write one board only.
Needs pyserial. Exit code 0 = every given board has its keys. Never prints key bytes.
"""
import argparse
import hashlib
import json
import subprocess
import sys
import time
from pathlib import Path

import serial

ROOT = Path(__file__).resolve().parent.parent
KEYS = ROOT / "keys"
SIZES = {"dk": 2400, "ek": 1184}
CHUNK = 64


def key_file(node, kind):
    return KEYS / f"node_{node.lower()}_{kind}.bin"


def make_keys():
    files = [key_file(node, kind) for node in "AB" for kind in SIZES]
    present = [f for f in files if f.exists()]
    if len(present) == len(files):
        print("using the keys in keys/")
        return
    if present:
        sys.exit(f"keys/ is incomplete: only {', '.join(f.name for f in present)}")
    KEYS.mkdir(exist_ok=True)
    script = ("set -e; cmake -S tools/keygen -B tools/keygen/build -G Ninja; "
              "cmake --build tools/keygen/build; tools/keygen/build/keygen keys")
    result = subprocess.run(["wsl", "-e", "bash", "-c", script], cwd=ROOT,
                            capture_output=True, text=True)
    if result.returncode != 0:
        sys.exit(f"Making the keys failed:\n{result.stdout}{result.stderr}")
    print("new keys in keys/")


def read_key(node, kind):
    data = key_file(node, kind).read_bytes()
    if len(data) != SIZES[kind]:
        sys.exit(f"{key_file(node, kind).name} has the wrong size")
    return data


def ask(port, command, seconds=2.0):
    """Sends one PROV command and returns the board's answer."""
    port.write(f"PROV {command}\n".encode("ascii"))
    pending = b""
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        pending += port.read(max(1, port.in_waiting))
        *lines, pending = pending.split(b"\n")
        for line in lines:
            try:
                message = json.loads(line)
            except ValueError:
                continue
            if message.get("t") == "prov":
                return message
    # The command itself may hold key bytes: name only its first word.
    sys.exit(f"{port.port}: no answer to PROV {command.split()[0]}")


def expect_ok(port, command):
    answer = ask(port, command)
    if answer["ok"] != 1:
        sys.exit(f"{port.port}: PROV {command.split()[0]} failed: {answer['state']}")
    return answer


def provision(node, port_name):
    peer = "B" if node == "A" else "A"
    keys = read_key(node, "dk") + read_key(peer, "ek")
    with serial.Serial(port_name, 921600, timeout=0.05) as port:
        port.reset_input_buffer()
        if ask(port, "STATUS")["n"] != node:
            sys.exit(f"{port_name} is not node {node}")
        expect_ok(port, f"BEGIN {node}")
        for offset in range(0, len(keys), CHUNK):
            answer = expect_ok(port, f"DATA {offset} {keys[offset:offset + CHUNK].hex()}")
            if answer["received"] != min(offset + CHUNK, len(keys)):
                sys.exit(f"{port_name}: lost data")
        expect_ok(port, f"COMMIT {hashlib.sha256(keys).hexdigest()}")
        expect_ok(port, "STATUS")
    print(f"node {node} on {port_name}: keys stored and checked")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    parser.add_argument("--port-a")
    parser.add_argument("--port-b")
    args = parser.parse_args()
    if not (args.port_a or args.port_b):
        parser.error("give --port-a, --port-b or both")
    make_keys()
    for node, port in (("A", args.port_a), ("B", args.port_b)):
        if port:
            provision(node, port)
    return 0


if __name__ == "__main__":
    sys.exit(main())
