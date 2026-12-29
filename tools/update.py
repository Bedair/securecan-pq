"""Builds, signs and sends a firmware update to node A or B, over node A's serial port.

    python tools/update.py A|B [--port-a COM15] [--port-b COM16] [--image securecan_b.bin] [--security 2]

Without --image the firmware is built first (firmware/CMakePresets.json; needs cmake and ninja on PATH). The image
is signed with LMS for this node, with the next version number, and kept in keys/firmware/. Node A takes it over
the serial port and passes it on to node B over CAN, while the nodes keep working. It is activated only while node A's
brake pedal (its user button) is held: the tool asks for it and waits up to a minute.

--security raises the lowest version that the node will ever accept again: use a higher number once older images
have a known weakness. Boards: tools/install.py and tools/provision.py. The dashboard does the same with its UPDATE
buttons; close it before you use this tool. Needs pyserial. Exit code 0 = the new image runs and has confirmed itself.
"""
import argparse
import hashlib
import os
import struct
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path

from lms_signer import FIRMWARE_FOLDER, ROOT, SIGNATURE_BYTES, Signer, SignerError
from rotate import RotationError, SerialLink

BUILD = ROOT / "firmware" / os.environ.get("SECURECAN_BUILD", "build")  # build-portable: Keccak in portable C
PACKAGES = ROOT / "keys" / "firmware"  # signed images, not secret
HARDWARE = 0x05620001  # firmware/lib/image/image.h, as is the manifest's layout
MANIFEST = struct.Struct("<18s1sBIIII32s")
DOMAIN, FORMAT = b"SecureCAN-PQ fw v1", 1
MAX_IMAGE = 192 * 1024
DEFAULT_SECURITY = 2  # 1 is the "old firmware with a weakness" of the rollback attack
CHUNK, WINDOW = 64, 3  # as in tools/rotate.py
TRIES = 3  # of a request that got no answer: a rekey in the middle makes one fail
PEER = {"A": "B", "B": "A"}


class UpdateError(Exception):
    pass


class Refused(UpdateError):
    """The node's own reason, for example BAD_SIGNATURE."""

    def __init__(self, why):
        super().__init__(why)
        self.why = why


@dataclass
class Package:
    signed: bytes  # manifest and signature
    image: bytes

    @property
    def version(self):
        return MANIFEST.unpack(self.signed[:MANIFEST.size])[4]

    @property
    def security(self):
        return MANIFEST.unpack(self.signed[:MANIFEST.size])[5]


def read_image(name):
    """An image of the last build, by name, or any file. Filled up to a multiple of 16 bytes."""
    path = Path(name) if Path(name).is_file() else BUILD / name
    if not path.is_file():
        raise UpdateError(f"no image {name}: build the firmware first")
    data = path.read_bytes()
    data += b"\xff" * (-len(data) % 16)
    if not 0 < len(data) <= MAX_IMAGE:
        raise UpdateError(f"{path.name} does not fit the slot")
    return data


def manifest(node, version, security, image, hardware=HARDWARE):
    return MANIFEST.pack(DOMAIN, node.encode("ascii"), FORMAT, hardware, version, security, len(image),
                         hashlib.sha256(image).digest())


def make_package(node, image, security=DEFAULT_SECURITY, above=0, save=None):
    """Signs an image with the next version number of that node, above the given one."""
    with Signer(FIRMWARE_FOLDER) as signer:
        version = signer.next_version(node, above)
        body = manifest(node, version, security, image)
        package = Package(body + signer.sign_firmware(node, version, body), image)
    PACKAGES.mkdir(parents=True, exist_ok=True)
    (PACKAGES / (save or f"{node}_latest.bin")).write_bytes(package.signed + image)
    return package


def load_package(name):
    data = (PACKAGES / name).read_bytes()
    size = MANIFEST.size + SIGNATURE_BYTES
    return Package(data[:size], data[size:])


def build():
    result = subprocess.run(["cmake", "--preset", "firmware"], cwd=ROOT / "firmware", capture_output=True, text=True)
    if result.returncode == 0:
        result = subprocess.run(["cmake", "--build", "--preset", "firmware"], cwd=ROOT / "firmware",
                                capture_output=True, text=True)
    if result.returncode != 0:
        raise UpdateError(f"the build failed:\n{result.stdout[-2000:]}{result.stderr[-2000:]}")


class Updater:
    """link: as for rotate.Rotator."""

    def __init__(self, link, progress=lambda state, **details: None):
        self.link = link
        self.progress = progress
        self.inbox = []
        self.firmware = {}  # latest "fw" line of each node

    def wait(self, accept, seconds, what):
        deadline = time.perf_counter() + seconds
        while True:
            for m in self.link.read():
                if m["t"] == "fw":
                    self.firmware[m["n"]] = m
                self.inbox.append(m)
            while self.inbox:
                m = self.inbox.pop(0)
                if accept(m):
                    return m
            if time.perf_counter() > deadline:
                raise UpdateError(f"no {what}")
            time.sleep(0.001)

    def read_firmware(self):
        self.firmware = {}
        self.inbox.clear()
        self.wait(lambda m: len(self.firmware) == 2, 3, "firmware versions from both nodes")
        self.inbox.clear()

    def taken(self):
        m = self.wait(lambda m: m["n"] == "A" and m["t"] == "udsin", 2, "answer to UDS")
        if not m["ok"]:
            raise Refused(m["state"])
        return 1

    def hand_over(self, node, message):
        lines = [f"DATA {i} {message[i:i + CHUNK].hex()}" for i in range(0, len(message), CHUNK)]
        lines = [f"BEGIN {node}", *lines, f"SEND {hashlib.sha256(message).hexdigest()}"]
        answered = 0
        for sent, line in enumerate(lines):
            while sent - answered >= WINDOW:
                answered += self.taken()
            self.link.send("A", "UDS " + line)
        while answered < len(lines):
            answered += self.taken()

    def request(self, node, message):
        """The positive answer to a request, or Refused."""
        for attempt in range(TRIES):
            self.inbox = [m for m in self.inbox if m["t"] != "uds"]
            self.hand_over(node, message)
            m = self.wait(lambda m: m["n"] == "A" and m["t"] == "uds", 7, "answer to a request")
            answer = bytes.fromhex(m["hex"])
            if answer[0] == message[0] + 0x40:
                return answer
            if m["why"] not in ("TIMEOUT", "NO_SESSION") or attempt == TRIES - 1:
                raise Refused(m["why"])
            time.sleep(0.5)

    def download(self, node, package):
        """Returns the seconds for the checks and the erase, for the data, and for the final check."""
        times = [time.perf_counter()]
        answer = self.request(node, b"\x34" + package.signed)
        block = int.from_bytes(answer[2:4], "big")
        times.append(time.perf_counter())
        count = -(-len(package.image) // block)
        for i in range(count):
            self.request(node, bytes([0x36, (i + 1) & 0xFF]) + package.image[i * block:(i + 1) * block])
            self.progress("SENDING", node=node, version=package.version, done=i + 1, blocks=count)
        times.append(time.perf_counter())
        self.request(node, b"\x37")
        times.append(time.perf_counter())
        self.progress("COMPLETE", node=node, version=package.version)
        return [b - a for a, b in zip(times, times[1:])]

    def activate(self, node, version, wait_for_brake=0):
        """Returns the seconds until the image has confirmed itself."""
        deadline = time.perf_counter() + wait_for_brake
        asked = False
        while True:
            try:
                began = time.perf_counter()
                self.request(node, b"\x31\x01\xf0\x01")
                break
            except Refused as error:
                if error.why != "NOT_STANDSTILL" or time.perf_counter() > deadline:
                    raise
            if not asked:
                self.progress("PRESS_BRAKE", node=node, version=version)
                asked = True
            time.sleep(0.2)
        self.progress("ACTIVATED", node=node, version=version)
        return self.confirmed(node, version, began)

    def confirmed(self, node, version, began):
        self.wait(lambda m: m["n"] == node and m["t"] == "upd" and m["state"] == "CONFIRMED" and m["ver"] == version,
                  15, "confirmation by the new image")
        seconds = time.perf_counter() - began
        self.progress("DONE", node=node, version=version, ms=round(seconds * 1000))
        return seconds

    def update(self, node, image, security=None, wait_for_brake=60):
        self.read_firmware()
        running = self.firmware[node]
        security = max(security or 0, running["least"], DEFAULT_SECURITY)
        self.progress("SIGNING", node=node, version=0)
        package = make_package(node, image, security, running["ver"])
        self.progress("STARTED", node=node, version=package.version)
        times = self.download(node, package)
        return package, times, self.activate(node, package.version, wait_for_brake)

    # --- Attacks: an image that the node must not take.

    def forged(self, node):
        """The attacker's own image with a manifest that fits it, and a signature taken from a genuine one."""
        image = os.urandom(4096)
        genuine = PACKAGES / f"{node}_latest.bin"
        signature = (load_package(genuine.name).signed[MANIFEST.size:] if genuine.is_file() else
                     struct.pack(">III", 0, 0, 4) + os.urandom(SIGNATURE_BYTES - 12))
        running = self.firmware[node]
        return Package(manifest(node, running["ver"] + 1, running["least"], image) + signature, image)

    def rollback(self, node):
        """A genuine old image: signed once, then used again."""
        name = f"{node}_rollback.bin"
        if self.firmware[node]["least"] == 0:
            raise UpdateError("the node has no lowest security version yet")
        if not (PACKAGES / name).is_file():
            image = read_image(f"securecan_{node.lower()}.bin")
            make_package(node, image, self.firmware[node]["least"] - 1, save=name)
        return load_package(name)

    def wrong_node(self, node):
        """A genuine image, but the other node's."""
        name = f"{PEER[node]}_latest.bin"
        if not (PACKAGES / name).is_file():
            raise UpdateError(f"no signed image for node {PEER[node]} yet")
        return load_package(name)

    def attack(self, kind):
        """Returns the verdicts of both nodes, for example {"A": "ROLLBACK", "B": "ROLLBACK"}."""
        self.read_firmware()
        self.progress("ATTACK", kind=kind)
        verdicts = {}
        for node in "AB":
            package = {"FORGED": self.forged, "ROLLBACK": self.rollback, "WRONG_NODE": self.wrong_node}[kind](node)
            try:
                self.request(node, b"\x34" + package.signed)
                verdicts[node] = "ACCEPTED"
            except Refused as error:
                verdicts[node] = error.why
        self.progress("ATTACK_DONE", kind=kind, a=verdicts["A"], b=verdicts["B"])
        return verdicts


def show(state, **details):
    if state == "PRESS_BRAKE":
        print("hold node A's user button (the brake pedal) ...", flush=True)
    elif state != "SENDING":
        print(state.lower(), details, flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    parser.add_argument("node", choices=("A", "B"))
    parser.add_argument("--port-a", default="COM15")
    parser.add_argument("--port-b", default="COM16")
    parser.add_argument("--image")
    parser.add_argument("--security", type=int)
    args = parser.parse_args()
    try:
        if not args.image:
            print("building ...", flush=True)
            build()
        image = read_image(args.image or f"securecan_{args.node.lower()}.bin")
        updater = Updater(SerialLink(args.port_a, args.port_b), show)
        package, times, seconds = updater.update(args.node, image, args.security)
    except (UpdateError, RotationError, SignerError) as error:
        sys.exit(f"The previous image stays in use: {error}")
    print(f"node {args.node} runs version {package.version}; download {sum(times):.1f} s, "
          f"from activation to a confirmed session {seconds * 1000:.0f} ms")
    return 0


if __name__ == "__main__":
    sys.exit(main())
