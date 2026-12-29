"""tools/lms_signer.py: signatures are right, and no one-time key is ever used twice, whatever happens to the files.

    python3 test_signer.py <output file for test_lms>
"""
import hashlib
import json
import os
import shutil
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools"))
import lms_signer  # noqa: E402
from lms_signer import DOMAINS, LEAVES, SIGNATURE_BYTES, Signer, SignerError  # noqa: E402

EK, S = bytes(range(256)) * 4 + bytes(160), bytes(range(32))


REAL_LEAVES = 32


def few_leaves(identifier, seed):
    """All 32768 would take minutes. The first ones are real; for the tree, the others are just numbers."""
    real = lms_signer.one_time_public_keys((identifier, seed, 0, REAL_LEAVES))
    return real + [hashlib.sha256(b"test only" + q.to_bytes(4, "big")).digest() for q in range(REAL_LEAVES, LEAVES)]


def refused(action, text):
    try:
        action()
    except SignerError as error:
        assert text in str(error), f"{error!r} instead of {text!r}"
        return
    raise AssertionError(f"not refused: {text}")


def index_of(signature):
    return int.from_bytes(signature[4:8], "big")


class Stop(Exception):
    """The computer stops here."""


def with_crash_at(step, action):
    """Runs action, but stops at the given write to the disk. Returns True if it got that far."""
    done = 0
    real = os.fsync, os.replace

    def counted(function):
        def call(*args):
            nonlocal done
            done += 1
            if done == step:
                raise Stop
            return function(*args)
        return call

    os.fsync, os.replace = map(counted, real)
    try:
        action()
    except Stop:
        return True
    finally:
        os.fsync, os.replace = real
    return False


def main():
    with tempfile.TemporaryDirectory() as temporary:
        base = Path(temporary) / "base"
        Signer.create(base, "cert", few_leaves)
        refused(lambda: Signer.create(base, "cert", few_leaves), "not empty")

        def fresh():
            folder = Path(temporary) / "copy"
            shutil.rmtree(folder, ignore_errors=True)
            shutil.copytree(base, folder)
            return folder

        # Signatures of several runs: each takes the next index. test_lms checks them with the nodes' code.
        folder = fresh()
        certs = []
        for run in range(4):
            with Signer(folder) as signer:
                public_key = signer.public_key
                for node in "AB":
                    version = signer.next_version(node, 7 if run == 2 else 0)
                    certs.append(signer.certify(node, version, EK, S))
                    refused(lambda: signer.certify(node, version, EK, S), "already signed")
        assert [index_of(c[-SIGNATURE_BYTES:]) for c in certs] == list(range(8))
        assert [int.from_bytes(c[1:5], "little") for c in certs] == [1, 1, 2, 2, 8, 8, 9, 9]
        assert len({c[-SIGNATURE_BYTES:] for c in certs}) == 8 and all(len(c) == lms_signer.CERT_BYTES for c in certs)
        Path(sys.argv[1]).write_bytes(public_key + b"".join(certs))

        state, journal, tree = (folder / name for name in ("state.json", "journal.txt", "tree.bin"))
        good_state, good_journal, good_tree = state.read_bytes(), journal.read_bytes(), tree.read_bytes()

        def restore():
            state.write_bytes(good_state)
            journal.write_bytes(good_journal)
            tree.write_bytes(good_tree)

        def open_signer(**options):
            with Signer(folder, **options) as signer:
                return signer.state["next_index"]

        # Only one at a time.
        with Signer(folder):
            refused(open_signer, "another program")

        # Missing files, also when asked to recover.
        for path in (state, journal, tree):
            path.unlink()
            refused(open_signer, "missing")
            refused(lambda: open_signer(recover=True), "missing")
            restore()
        refused(lambda: Signer(Path(temporary) / "nothing"), "missing")

        # Damaged state: any changed value, or a part of the file.
        for change in (lambda s: s.update(next_index=0), lambda s: s["versions"].update(A=0),
                       lambda s: s.update(seed="00" * 32), lambda s: s.pop("checksum")):
            content = json.loads(good_state)
            change(content)
            state.write_text(json.dumps(content))
            refused(open_signer, "damaged")
            refused(lambda: open_signer(recover=True), "damaged")
        state.write_bytes(good_state[:-10])
        refused(open_signer, "damaged")
        restore()
        tree.write_bytes(good_tree[:-1] + bytes([good_tree[-1] ^ 1]))
        refused(open_signer, "tree.bin is damaged")
        restore()

        # Older state file: refused; recovery goes on behind the journal.
        state.write_bytes((base / "state.json").read_bytes())
        refused(open_signer, "journal.txt says 8")
        assert open_signer(recover=True) == 8 and open_signer() == 8
        restore()

        # Older or changed journal.
        lines = good_journal.splitlines(keepends=True)
        journal.write_bytes(b"".join(lines[:5]))
        refused(open_signer, "journal.txt says 4")
        assert open_signer(recover=True) == 8 and open_signer() == 8
        for bad in (lines[:3] + lines[4:], lines + lines[-1:]):
            journal.write_bytes(b"".join(bad))
            refused(open_signer, "damaged")
        journal.write_bytes(b"key 00\n" + b"".join(lines[1:]))
        refused(open_signer, "another key")
        restore()

        # A crash at every single write: afterwards the signer goes on, or refuses until recovery; an index
        # that may have been used never comes back.
        step, seen = 1, set()
        while True:
            folder = fresh()
            given = []

            def sign():
                with Signer(folder) as signer:
                    given.append(index_of(signer.certify("A", 1, EK, S)[-SIGNATURE_BYTES:]))

            crashed = with_crash_at(step, sign)
            try:
                with Signer(folder) as signer:
                    seen.add("goes on")
                    after = index_of(signer.certify("B", 1, EK, S)[-SIGNATURE_BYTES:])
            except SignerError as error:
                assert "recover" in str(error)
                seen.add("recovered")
                with Signer(folder, recover=True) as signer:
                    after = index_of(signer.certify("B", 1, EK, S)[-SIGNATURE_BYTES:])
            journal_lines = (folder / "journal.txt").read_text().splitlines()[1:]
            assert [int(line.split()[0]) for line in journal_lines] == list(range(after + 1))
            assert not given or after > given[0]
            if not crashed:
                assert given == [0] and after == 1
                break
            assert not given  # nothing leaves the signer before the state is safe
            step += 1
        assert step >= 4 and seen == {"goes on", "recovered"}, (step, seen)

        # A line cut off in the journal.
        folder = fresh()
        with open(folder / "journal.txt", "ab") as f:
            f.write(b"0 12")
        refused(lambda: Signer(folder), "broken line")
        with Signer(folder, recover=True) as signer:
            assert index_of(signer.sign(DOMAINS["cert"] + b"x")) == 1

        # The key is used up.
        folder = fresh()
        with Signer(folder) as signer:
            signer.state["next_index"] = LEAVES
            refused(lambda: signer.sign(DOMAINS["cert"] + b"x"), "used up")

        # Versions for provisioning are above everything signed.
        folder = fresh()
        with Signer(folder) as signer:
            signer.certify("B", 5, EK, S)
            assert signer.reserve_version(2) == 6 and signer.next_version("A") == 7

        # Each key signs for its own purpose only.
        assert DOMAINS == {"cert": b"SecureCAN-PQ cert v1", "firmware": b"SecureCAN-PQ fw v1"}
        with Signer(fresh()) as signer:
            refused(lambda: signer.sign(DOMAINS["firmware"] + b"x"), "only for the purpose cert")
            assert signer.state["next_index"] == 0
    print("signer: all checks passed")


if __name__ == "__main__":
    main()
