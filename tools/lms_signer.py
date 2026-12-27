"""Signs with LMS (RFC 8554): HSS with one level, LMS_SHA256_M32_H15, LMOTS_SHA256_N32_W8.

    python tools/lms_signer.py create cert|firmware     makes the key (once; some minutes)
    python tools/lms_signer.py status cert|firmware     checks the state and shows how many signatures are left
    python tools/lms_signer.py recover cert|firmware    after a crash: gives up the index that may have been used

There are two keys, each with its own state: keys/lms_cert/ signs key certificates, keys/lms_firmware/ signs
firmware manifests. Neither signs for the other purpose.

An LMS key consists of 32768 one-time keys. Signing twice with the same one lets an attacker forge signatures.
So every index is marked as used on disk, in the state file and in a journal, before it signs. The signer
refuses to work if one of them is missing or damaged, or if they disagree. Never copy or restore a
folder: if both files are put back together to an older state, nothing here can notice it.

Uses pyhsslms (tools/third_party), unmodified. Never prints key bytes.
"""
import argparse
import concurrent.futures
import hashlib
import json
import os
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools" / "third_party" / "pyhsslms"))
import pyhsslms.pyhsslms as lms  # noqa: E402

CERT_FOLDER, FIRMWARE_FOLDER = ROOT / "keys" / "lms_cert", ROOT / "keys" / "lms_firmware"
FOLDERS = {"cert": CERT_FOLDER, "firmware": FIRMWARE_FOLDER}
LMS_TYPE, OTS_TYPE = lms.lms_sha256_m32_h15, lms.lmots_sha256_n32_w8
PARAMETERS = "HSS L=1, LMS_SHA256_M32_H15, LMOTS_SHA256_N32_W8"
HEIGHT = 15
LEAVES = 1 << HEIGHT
DOMAINS = {"cert": b"SecureCAN-PQ cert v1", "firmware": b"SecureCAN-PQ fw v1"}
EK_BYTES, S_BYTES, SIGNATURE_BYTES = 1184, 32, 1616
CERT_BYTES = 5 + EK_BYTES + S_BYTES + SIGNATURE_BYTES


class SignerError(Exception):
    pass


class OneTimeKeys:
    """In place of the library's list of all one-time keys: makes the one that is asked for."""

    def __init__(self, identifier, seed):
        self.identifier, self.seed = identifier, seed

    def __getitem__(self, index):
        return lms.LmotsPrivateKey(I=self.identifier, q=lms.u32(index), SEED=self.seed, lmots_type=OTS_TYPE)


def one_time_public_keys(job):
    """The public keys of some leaves; about 10 ms each."""
    identifier, seed, first, count = job
    keys = OneTimeKeys(identifier, seed)
    return [keys[q].publicKey().K for q in range(first, first + count)]


def all_leaves(identifier, seed):
    """Spread over half of the processors, so that the computer stays usable."""
    jobs = [(identifier, seed, first, 256) for first in range(0, LEAVES, 256)]
    with concurrent.futures.ProcessPoolExecutor(max(1, (os.cpu_count() or 2) // 2)) as pool:
        return [k for part in pool.map(one_time_public_keys, jobs) for k in part]


def build_tree(key, leaves):
    """As the library does it, but from public keys that are already there."""
    key.ots_pub = [lms.LmotsPublicKey(key.I, lms.u32(q), k, OTS_TYPE) for q, k in enumerate(leaves)]
    key._nodes = {}
    key.pub = key._T(1)


def sync_folder(folder):
    if os.name == "posix":  # Windows cannot open a folder; NTFS journals the rename itself
        handle = os.open(folder, os.O_RDONLY)
        try:
            os.fsync(handle)
        finally:
            os.close(handle)


def write_synced(path, data):
    """Replaces the file at once: after a crash there is the old or the new one, never a part."""
    temporary = path.with_suffix(".new")
    with open(temporary, "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    os.replace(temporary, path)
    sync_folder(path.parent)


def checksum(state):
    content = {k: v for k, v in state.items() if k != "checksum"}
    return hashlib.sha256(json.dumps(content, sort_keys=True).encode("ascii")).hexdigest()


def take_lock(handle):
    """Until the file is closed, also by a crash. Two signers at a time could use the same index."""
    try:
        if os.name == "posix":
            import fcntl
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        else:
            import msvcrt
            msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
    except OSError:
        raise SignerError("another program is using the signer") from None


class Signer:
    """Open signer; use it in a with block."""

    def __init__(self, folder=CERT_FOLDER, recover=False):
        self.folder = Path(folder)
        self.tree_path = self.folder / "tree.bin"
        self.state_path = self.folder / "state.json"
        self.journal_path = self.folder / "journal.txt"
        for path in (self.state_path, self.journal_path, self.tree_path):
            if not path.is_file():
                raise SignerError(f"{path.name} is missing in {self.folder}: signing would be unsafe")
        self.lock = open(self.folder / "lock", "a+b")
        try:
            take_lock(self.lock)
            self.load(recover)
        except BaseException:
            self.close()
            raise

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    def close(self):
        self.lock.close()

    @staticmethod
    def create(folder, purpose, leaves=all_leaves):
        folder = Path(folder)
        if purpose not in DOMAINS:
            raise SignerError(f"unknown purpose {purpose}")
        folder.mkdir(parents=True, exist_ok=True)
        if any(folder.iterdir()):
            raise SignerError(f"{folder} is not empty: it may hold a key that has signed already")
        key = lms.LmsPrivateKey.__new__(lms.LmsPrivateKey)  # its constructor would take all leaves in one go
        key.lms_type, key.lmots_type, key.q = LMS_TYPE, OTS_TYPE, 0
        key.I, key.SEED = os.urandom(16), os.urandom(32)
        build_tree(key, leaves(key.I, key.SEED))
        tree = b"".join(key._nodes[r] for r in range(1, 2 * LEAVES))
        state = {"format": 2, "parameters": PARAMETERS, "purpose": purpose, "I": key.I.hex(), "seed": key.SEED.hex(),
                 "tree": hashlib.sha256(tree).hexdigest(), "next_index": 0, "versions": {"A": 0, "B": 0}}
        state["checksum"] = checksum(state)
        public = lms.u32(1) + key.publicKey().serialize()
        write_synced(folder / "tree.bin", tree)
        write_synced(folder / "journal.txt", f"key {hashlib.sha256(public).hexdigest()}\n".encode("ascii"))
        write_synced(folder / "state.json", json.dumps(state).encode("ascii"))

    def load(self, recover):
        try:
            self.state = json.loads(self.state_path.read_text("ascii"))
            good = self.state["checksum"] == checksum(self.state) and self.state["format"] == 2
        except (ValueError, KeyError, TypeError):
            good = False
        if not good:
            raise SignerError("state.json is damaged")
        self.purpose = self.state["purpose"]
        nodes = self.tree_path.read_bytes()
        if hashlib.sha256(nodes).hexdigest() != self.state["tree"]:
            raise SignerError("tree.bin is damaged")
        # The library would compute all one-time public keys again; the tree has them.
        key = self.key = lms.LmsPrivateKey.__new__(lms.LmsPrivateKey)
        key.lms_type, key.lmots_type = LMS_TYPE, OTS_TYPE
        key.I, key.SEED = bytes.fromhex(self.state["I"]), bytes.fromhex(self.state["seed"])
        key._nodes = {r: nodes[32 * (r - 1):32 * r] for r in range(1, 2 * LEAVES)}
        key.pub = key._nodes[1]
        key.ots_priv = OneTimeKeys(key.I, key.SEED)
        self.public_key = lms.u32(1) + key.publicKey().serialize()
        self.check_journal(recover)

    def check_journal(self, recover):
        head, _, rest = self.journal_path.read_bytes().partition(b"\n")
        if head.decode("ascii", "replace") != f"key {hashlib.sha256(self.public_key).hexdigest()}":
            raise SignerError("journal.txt belongs to another key")
        lines = rest.split(b"\n")
        torn = lines.pop() != b""
        used = [line.split(b" ")[0] for line in lines]
        if used != [str(i).encode("ascii") for i in range(len(used))]:
            raise SignerError("journal.txt is damaged")
        index = self.state["next_index"]
        if len(used) == index and not torn:
            return
        if not recover:
            raise SignerError(f"state.json says {index} signatures were made, journal.txt says {len(used)}"
                              f"{' and a broken line' if torn else ''}. If a program was stopped while it "
                              f"signed, run: python tools/lms_signer.py recover {self.purpose}")
        # Whatever may have been used is given up.
        index = max(index, len(used) + (1 if torn else 0))
        good = b"".join(line + b"\n" for line in [head] + lines)
        skipped = "".join(f"{i} skipped\n" for i in range(len(used), index))
        write_synced(self.journal_path, good + skipped.encode("ascii"))
        self.state["next_index"] = index
        self.save_state()

    def save_state(self):
        self.state["checksum"] = checksum(self.state)
        write_synced(self.state_path, json.dumps(self.state).encode("ascii"))

    def remaining(self):
        return LEAVES - self.state["next_index"]

    def reserve_index(self, message):
        """Marks the next index as used, on the disk, in both files."""
        index = self.state["next_index"]
        if index >= LEAVES:
            raise SignerError("the LMS key is used up: make a new one and write the trust anchor again")
        with open(self.journal_path, "ab") as f:
            f.write(f"{index} {hashlib.sha256(message).hexdigest()}\n".encode("ascii"))
            f.flush()
            os.fsync(f.fileno())
        self.state["next_index"] = index + 1
        self.save_state()
        return index

    def sign(self, message):
        """HSS signature of 1616 bytes. The message begins with the domain of the key's purpose."""
        if not message.startswith(DOMAINS[self.purpose]):
            raise SignerError(f"this key signs only for the purpose {self.purpose}")
        self.key.q = self.reserve_index(message)
        signature = lms.u32(0) + self.key.sign(message)
        if not lms.HssPublicKey.deserialize(self.public_key).verify(message, signature):
            raise SignerError("the new signature is wrong; it was not given out")
        return signature

    def next_version(self, node, stored=0):
        return max(self.state["versions"].get(node, 0), stored) + 1

    def reserve_version(self, stored):
        """For tools/provision.py: a version for both nodes' keys, above every certificate ever signed."""
        version = max(self.next_version(node, stored) for node in "AB")
        self.state["versions"].update({"A": version, "B": version})
        self.save_state()
        return version

    def certify(self, node, version, ek, s):
        """A key certificate for one node. Each version is signed once."""
        if len(ek) != EK_BYTES or len(s) != S_BYTES:
            raise SignerError("public keys of the wrong size")
        if version < self.next_version(node):
            raise SignerError(f"version {version} of node {node}'s keys was already signed or passed over")
        self.state["versions"][node] = version  # saved together with the index
        body = node.encode("ascii") + struct.pack("<I", version) + ek + s
        return body + self.sign(DOMAINS["cert"] + body)


    def sign_firmware(self, node, version, manifest):
        """The signature for a firmware manifest (tools/update.py). Each version is signed once."""
        if version < self.next_version(node):
            raise SignerError(f"version {version} of node {node}'s firmware was already signed or passed over")
        self.state["versions"][node] = version  # saved together with the index
        return self.sign(manifest)


def anchor_page(magic, public_key):
    """A trust anchor as firmware/lib/lms/anchor.h has it."""
    content = magic + public_key
    return content + hashlib.sha256(content).digest()


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    parser.add_argument("command", choices=("create", "status", "recover"))
    parser.add_argument("purpose", choices=tuple(FOLDERS))
    args = parser.parse_args()
    folder = FOLDERS[args.purpose]
    try:
        if args.command == "create":
            Signer.create(folder, args.purpose)
        with Signer(folder, recover=args.command == "recover") as signer:
            print(f"{args.purpose} signer ready: {signer.remaining()} of {LEAVES} signatures left, latest versions "
                  f"A {signer.state['versions']['A']}, B {signer.state['versions']['B']}")
    except SignerError as error:
        sys.exit(f"signer: {error}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
