"""Makes the nodes' first static keys and the LMS signing key, and writes both boards.

    python tools/provision.py --port-a COM15 --sn-a <ST-LINK SN> --port-b COM16 --sn-b <ST-LINK SN>

Each board gets its key page over the serial port, and the trust anchor (the LMS public key) through the
ST-LINK: the firmware cannot write that page. Both boards are always done together, because they must hold the
same key versions. Later keys come from the boards themselves: see tools/rotate.py.

The static ML-KEM-768 and X25519 keys are made once, in keys/ (never committed), by tools/keygen, which is
built and run in WSL. Existing keys are used again. To replace them, delete the node_* files in keys/ first.
The LMS key for key certificates is made once, in keys/lms_cert/ (tools/lms_signer.py). Do not delete that
folder: the old certificates would lose their protection against being used again.
Both boards must run the firmware: tools/install.py. Needs pyserial, and STM32_Programmer_CLI on PATH.
Exit code 0 = both boards have keys and anchor. Never prints key bytes.
"""
import argparse
import hashlib
import json
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import serial

from lms_signer import CERT_FOLDER, Signer, SignerError, anchor_page
from stlink import write

ROOT = Path(__file__).resolve().parent.parent
KEYS = ROOT / "keys"
SIZES = {"dk": 2400, "ek": 1184, "xs": 32, "xp": 32}  # ML-KEM private, public; X25519 private, public
PAIRS = {"mlkem": ("dk", "ek"), "x25519": ("xs", "xp")}
CHUNK = 64
ANCHOR_ADDRESSES = ("0x08038000", "0x08078000")  # one in each flash bank: firmware/app/port_flash.h


def key_file(node, kind):
    return KEYS / f"node_{node.lower()}_{kind}.bin"


def make_keys():
    missing = []
    for name, kinds in PAIRS.items():
        files = [key_file(node, kind) for node in "AB" for kind in kinds]
        present = [f for f in files if f.exists()]
        if not present:
            missing.append(name)
        elif len(present) != len(files):
            sys.exit(f"keys/ is incomplete: of the {name} keys only {', '.join(f.name for f in present)}")
    if not missing:
        print("using the keys in keys/")
        return
    KEYS.mkdir(exist_ok=True)
    script = ("set -e; cmake -S tools/keygen -B tools/keygen/build -G Ninja; "
              "cmake --build tools/keygen/build; "
              + "; ".join(f"tools/keygen/build/keygen keys {name}" for name in missing))
    result = subprocess.run(["wsl", "-e", "bash", "-c", script], cwd=ROOT,
                            capture_output=True, text=True)
    if result.returncode != 0:
        sys.exit(f"Making the keys failed:\n{result.stdout}{result.stderr}")
    print(f"new {' and '.join(missing)} keys in keys/")


def read_key(node, kind):
    data = key_file(node, kind).read_bytes()
    if len(data) != SIZES[kind]:
        sys.exit(f"{key_file(node, kind).name} has the wrong size")
    return data


def ask(port, command, seconds=2.0, tries=1):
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
    if tries > 1:
        return ask(port, command, seconds, tries - 1)
    # The command itself may hold key bytes: name only its first word.
    sys.exit(f"{port.port}: no answer to PROV {command.split()[0]}")


def expect_ok(port, command):
    answer = ask(port, command)
    if answer["ok"] != 1:
        sys.exit(f"{port.port}: PROV {command.split()[0]} failed: {answer['state']}")
    return answer


def write_anchor(sn, public_key):
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / "anchor.bin"
        path.write_bytes(anchor_page(b"SCQA", public_key))
        for address in ANCHOR_ADDRESSES:
            write(sn, path, address)


def write_keys(node, port, version):
    peer = "B" if node == "A" else "A"
    # The order of nvm_keys_t in firmware/lib/nvm/nvm.h
    keys = read_key(node, "dk") + read_key(peer, "ek") + read_key(node, "xs") + read_key(peer, "xp")
    expect_ok(port, f"BEGIN {node} {version} {version}")
    for offset in range(0, len(keys), CHUNK):
        answer = expect_ok(port, f"DATA {offset} {keys[offset:offset + CHUNK].hex()}")
        if answer["received"] != min(offset + CHUNK, len(keys)):
            sys.exit(f"{port.port}: lost data")
    expect_ok(port, f"COMMIT {hashlib.sha256(keys).hexdigest()}")
    status = expect_ok(port, "STATUS")
    if (status["va"], status["vb"], status["anchor"]) != (version, version, 1):
        sys.exit(f"{port.port}: the board does not report the new keys and the trust anchor")
    print(f"node {node} on {port.port}: keys (version {version}) and trust anchor stored and checked")


def open_board(node, name):
    port = serial.Serial(name, 921600, timeout=0.05)
    time.sleep(0.5)
    port.reset_input_buffer()
    status = ask(port, "STATUS", tries=3)  # right after a restart the first line may get lost
    if status["n"] != node or "anchor" not in status:
        sys.exit(f"{name} is not node {node} with the current firmware")
    print(f"node {node} on {name}: key pages before: {status['state']}, versions {status['va']} and {status['vb']}")
    return port, max(status["va"], status["vb"])


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    for node in "ab":
        parser.add_argument(f"--port-{node}", required=True)
        parser.add_argument(f"--sn-{node}", required=True)
    args = parser.parse_args()
    make_keys()
    try:
        if not CERT_FOLDER.exists():
            print("making the LMS signing key, some minutes ...", flush=True)
            Signer.create(CERT_FOLDER, "cert")
        with Signer() as signer:
            for sn in (args.sn_a, args.sn_b):
                write_anchor(sn, signer.public_key)
            a, stored_a = open_board("A", args.port_a)
            b, stored_b = open_board("B", args.port_b)
            version = signer.reserve_version(max(stored_a, stored_b))
        write_keys("A", a, version)
        write_keys("B", b, version)
    except SignerError as error:
        sys.exit(f"signer: {error}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
