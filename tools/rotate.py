"""Rotates a node's static keys: node A or B makes new ones, this PC signs the public keys with LMS.

    python tools/rotate.py A|B [--port-a COM15] [--port-b COM16]

The dashboard does the same with its ROTATE buttons; close it before you use this tool. Boards and signer must
have been set up with tools/provision.py. Needs pyserial. Exit code 0 = both nodes use and store the new keys.
"""
import argparse
import hashlib
import json
import os
import struct
import sys
import time

import lms_signer
from lms_signer import ROOT, Signer, SignerError

CERTS = ROOT / "keys" / "key_certs"  # certificates already used, for the replay attack
PUBLIC_BYTES = lms_signer.EK_BYTES + lms_signer.S_BYTES
CHUNK = 64
WINDOW = 3  # lines on the way: node A's input buffer takes 512 characters
FOREIGN_NODE = "C"  # a third node of the same car: its certificates are genuine, but not for A or B


class RotationError(Exception):
    pass


class Rotator:
    """link.send(node, command) sends one line, link.read() returns the messages that have arrived since."""

    def __init__(self, link, progress=lambda state, **details: None, folder=lms_signer.CERT_FOLDER, certs=CERTS):
        self.link = link
        self.progress = progress
        self.folder = folder
        self.certs = certs
        self.inbox = []
        self.stored = {}  # key versions as the nodes report them

    def wait(self, accept, seconds, what):
        """Takes messages up to the first fitting one. A failed rotation ends the wait."""
        deadline = time.monotonic() + seconds
        while True:
            for m in self.link.read():
                if m["t"] == "keys":
                    self.stored[m["n"]] = {"A": m["va"], "B": m["vb"]}
                self.inbox.append(m)
            while self.inbox:
                m = self.inbox.pop(0)
                if accept(m):
                    return m
                if m["t"] == "rot" and m["state"] == "FAILED" and m["n"] == "A":
                    raise RotationError(f"node A gave up: {m['why']}")
            if time.monotonic() > deadline:
                raise RotationError(f"no {what}")
            time.sleep(0.001)

    def read_versions(self):
        self.stored = {}
        self.inbox.clear()
        self.wait(lambda m: len(self.stored) == 2, 3, "key versions from both nodes")
        self.inbox.clear()

    def public_keys(self):
        data = b""
        while len(data) < PUBLIC_BYTES:
            m = self.wait(lambda m: m["n"] == "A" and m["t"] == "pub", 4, "public keys from node A")
            if m["off"] != len(data):
                raise RotationError("a part of the public keys is missing")
            data += bytes.fromhex(m["hex"])
        return data

    def deliver(self, cert):
        """Gives a certificate to node A, which passes it on to node B."""
        lines = [f"DATA {i} {cert[i:i + CHUNK].hex()}" for i in range(0, len(cert), CHUNK)]
        lines = ["BEGIN", *lines, f"COMMIT {hashlib.sha256(cert).hexdigest()}"]
        answered = 0
        for sent, line in enumerate(lines):
            while sent - answered >= WINDOW:
                answered += self.cert_answer()
            self.link.send("A", "CERT " + line)
        while answered < len(lines):
            answered += self.cert_answer()

    def cert_answer(self):
        m = self.wait(lambda m: m["n"] == "A" and m["t"] == "cert", 2, "answer to CERT")
        if not m["ok"]:
            raise RotationError(f"node A refused the certificate's transfer: {m['state']}")
        return 1

    def rotate(self, node, versions_known=False):
        """Returns {"version", "total_ms", "pc_ms", "A": last message of node A, "B": of node B}."""
        if not versions_known:
            self.read_versions()
        with Signer(self.folder) as signer:
            version = signer.next_version(node, max(v[node] for v in self.stored.values()))
            began = time.monotonic()
            self.progress("STARTED", node=node, version=version)
            self.link.send("A", f"ROTATE {node} {version}")
            m = self.wait(lambda m: m["n"] == "A" and m["t"] == "cli" and m["cmd"] == "ROTATE", 2, "answer to ROTATE")
            if not m["ok"]:
                raise RotationError(f"node A refused: {m['state']}")
            keys = self.public_keys()
            self.progress("SIGNING", node=node, version=version)
            signing = time.monotonic()
            cert = signer.certify(node, version, keys[:lms_signer.EK_BYTES], keys[lms_signer.EK_BYTES:])
            signed = time.monotonic()
        self.save(node, version, cert)
        self.deliver(cert)
        self.progress("CHECKING", node=node, version=version)
        last = {}
        while len(last) < 2:
            m = self.wait(lambda m: m["t"] == "rot" and m["state"] == "SETTLED", 8, "new session with the new keys")
            last[m["n"]] = m
        result = {"version": version, "total_ms": (time.monotonic() - began) * 1000,
                  "pc_ms": (signed - signing) * 1000, **last}
        self.progress("DONE", node=node, version=version, total_ms=round(result["total_ms"]))
        return result

    def save(self, node, version, cert):
        self.certs.mkdir(parents=True, exist_ok=True)
        (self.certs / f"{node}_{version:010d}.bin").write_bytes(cert)

    # --- Attacks. None of them can use the signer's key for node A or B.

    def saved(self, node):
        return sorted(self.certs.glob(f"{node}_*.bin")) if self.certs.is_dir() else []

    def forged(self):
        """New keys of the attacker for node B, with a version high enough and the signature of a genuine
        certificate, or, if there is none yet, one of random numbers."""
        genuine = self.saved("B") or self.saved("A")
        signature = genuine[-1].read_bytes()[-lms_signer.SIGNATURE_BYTES:] if genuine else (
            struct.pack(">III", 0, 0, 4) + os.urandom(32 * 35) + struct.pack(">I", 7) + os.urandom(32 * lms_signer.HEIGHT))
        version = max(v["B"] for v in self.stored.values()) + 1
        return b"B" + struct.pack("<I", version) + os.urandom(PUBLIC_BYTES) + signature

    def replayed(self):
        used = self.saved("B") + self.saved("A")
        if not used:
            raise RotationError("no old certificate yet: rotate keys once first")
        return used[-1].read_bytes()

    def wrong_node(self):
        """Signed once by the real signer, then used again: every signature uses up a part of the key."""
        path = self.certs / f"{FOREIGN_NODE}.bin"
        if not path.exists():
            with Signer(self.folder) as signer:
                version = signer.next_version(FOREIGN_NODE)
                cert = signer.certify(FOREIGN_NODE, version, os.urandom(lms_signer.EK_BYTES),
                                      os.urandom(lms_signer.S_BYTES))
            self.certs.mkdir(parents=True, exist_ok=True)
            path.write_bytes(cert)
        return path.read_bytes()

    def attack(self, kind):
        """Returns the verdicts of both nodes, for example {"A": "BAD_SIGNATURE", "B": "BAD_SIGNATURE"}."""
        self.read_versions()
        cert = {"FORGED": self.forged, "REPLAYED": self.replayed, "WRONG_NODE": self.wrong_node}[kind]()
        self.progress("ATTACK", kind=kind)
        self.deliver(cert)
        verdicts = {}
        while len(verdicts) < 2:
            m = self.wait(lambda m: m["t"] == "rot" and m["state"] == "CERT", 4, "verdict on the certificate")
            verdicts[m["n"]] = m["why"]
        self.progress("ATTACK_DONE", kind=kind, a=verdicts["A"], b=verdicts["B"])
        return verdicts


class SerialLink:
    """Both boards directly at their serial ports."""

    def __init__(self, port_a, port_b, log=None):
        import serial
        self.ports = {"A": serial.Serial(port_a, 921600, timeout=0), "B": serial.Serial(port_b, 921600, timeout=0)}
        self.pending = {"A": b"", "B": b""}
        self.log = log
        self.listeners = []  # called with every message

    def send(self, node, command):
        self.ports[node].write(command.encode("ascii") + b"\n")

    def read(self):
        found = []
        for node, port in self.ports.items():
            *lines, self.pending[node] = (self.pending[node] + port.read(65536)).split(b"\n")
            for raw in lines:
                text = raw.decode("ascii", "replace").strip()
                text = text[max(text.rfind('{"n":'), 0):]  # after a reset: half a line, then a new one
                if self.log:
                    self.log.write(f"{time.time():.3f} {node} {text}\n")
                try:
                    message = json.loads(text)
                except ValueError:
                    continue
                if message.get("n") == node:
                    found.append(message)
                    for listener in self.listeners:
                        listener(message)
        return found


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    parser.add_argument("node", choices=("A", "B"))
    parser.add_argument("--port-a", default="COM15")
    parser.add_argument("--port-b", default="COM16")
    args = parser.parse_args()
    link = SerialLink(args.port_a, args.port_b)
    try:
        r = Rotator(link, lambda state, **details: print(state.lower(), details)).rotate(args.node)
    except (RotationError, SignerError) as error:
        sys.exit(f"The old keys stay in use: {error}")
    print(f"node {args.node} has new keys, version {r['version']}, after {r['total_ms']:.0f} ms")
    return 0


if __name__ == "__main__":
    sys.exit(main())
