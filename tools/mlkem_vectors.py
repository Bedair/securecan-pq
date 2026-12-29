"""The ML-KEM-768 cases of the NIST ACVP and Wycheproof files in tests/vectors, as requests for firmware/app/mlkem_check.c.

    python3 tools/mlkem_vectors.py <test_mlkem_vectors>    run them on the PC (part of tests/run.sh)

tools/mlkem_test.py sends the same requests to a board.
"""
import json
import subprocess
import sys
from collections import Counter
from pathlib import Path

VECTORS = Path(__file__).resolve().parent.parent / "tests" / "vectors"
EK, DK, CT, SS = 1184, 2400, 1088, 32


def expect(data, *lengths):
    """The parts in one piece, or None if one has a length that the C interface cannot take."""
    return b"".join(data) if [len(d) for d in data] == list(lengths) else None


def with_op(op, body):
    return None if body is None else op + body


def acvp_requests(folder=VECTORS / "acvp"):
    """(kind, request); the request is None for an input of a wrong length."""
    for prompt_path in sorted(folder.rglob("prompt.json")):
        if "ML-KEM" not in prompt_path.parent.name:
            continue
        prompt = json.loads(prompt_path.read_text(encoding="utf-8"))
        answers = json.loads(prompt_path.with_name("expectedResults.json").read_text(encoding="utf-8"))
        expected = {(g["tgId"], t["tcId"]): t for g in answers["testGroups"] for t in g["tests"]}
        for g in prompt["testGroups"]:
            if g["parameterSet"] != "ML-KEM-768":
                continue
            function = g.get("function", "keyGen")
            for t in g["tests"]:
                x = {k: bytes.fromhex(v) for k, v in {**g, **t}.items() if k in ("d", "z", "ek", "dk", "m", "c")}
                e = expected[g["tgId"], t["tcId"]]
                kind = f"ACVP {function}"
                if function == "keyGen":
                    yield kind, with_op(b"K", expect([x["d"] + x["z"], bytes.fromhex(e["ek"]), bytes.fromhex(e["dk"])],
                                                     64, EK, DK))
                elif function == "encapsulation":
                    yield kind, with_op(b"E", expect([x["ek"], x["m"], bytes.fromhex(e["c"]), bytes.fromhex(e["k"])],
                                                     EK, 32, CT, SS))
                elif function == "decapsulation" and g.get("keyFormat") == "seed":
                    yield kind, with_op(b"C", expect([x["d"] + x["z"], bytes(1 + EK), x["c"], bytes.fromhex(e["k"])],
                                                     64, 1 + EK, CT, SS))
                elif function == "decapsulation":
                    yield kind, with_op(b"D", expect([x["dk"], x["c"], bytes.fromhex(e["k"])], DK, CT, SS))
                elif function == "encapsulationKeyCheck":
                    yield kind, checked(b"P", x["ek"], EK, e["testPassed"])
                elif function == "decapsulationKeyCheck":
                    yield kind, checked(b"S", x["dk"], DK, e["testPassed"])
                else:
                    sys.exit(f"unknown ACVP function {function}")


def checked(op, key, length, valid):
    if len(key) != length and valid:
        sys.exit("a valid key of a wrong length")
    return op + key + bytes([valid]) if len(key) == length else None


def wycheproof_requests(folder=VECTORS / "wycheproof"):
    for path in sorted(folder.rglob("mlkem_768_*.json")):
        kind = f"Wycheproof {path.stem[len('mlkem_768_'):].removesuffix('_test') if path.stem != 'mlkem_768_test' else 'seed and decaps'}"
        for g in json.loads(path.read_text(encoding="utf-8"))["testGroups"]:
            for t in g["tests"]:
                x = {k: bytes.fromhex(v) for k, v in t.items() if k in ("seed", "ek", "dk", "m", "c", "K")}
                valid = {"valid": True, "invalid": False}[t["result"]]
                if path.stem == "mlkem_768_keygen_seed_test":
                    request = with_op(b"K", expect([x["seed"], x["ek"], x["dk"]], 64, EK, DK))
                elif path.stem == "mlkem_768_encaps_test":
                    request = (with_op(b"E", expect([x["ek"], x["m"], x["c"], x["K"]], EK, 32, CT, SS)) if valid else
                               checked(b"P", x["ek"], EK, False))
                elif path.stem == "mlkem_768_semi_expanded_decaps_test":
                    if valid:
                        request = with_op(b"D", expect([x["dk"], x["c"], x["K"]], DK, CT, SS))
                    else:  # with a ciphertext of the right length it must be the key that is wrong
                        request = checked(b"S", x["dk"], DK, False) if len(x["c"]) == CT else None
                elif path.stem == "mlkem_768_test":
                    request = with_op(b"C", expect([x["seed"], b"\1" + x.get("ek", b""), x["c"], x.get("K", b"")],
                                                   64, 1 + EK, CT, SS))
                    if not valid and request is not None:
                        sys.exit(f"{path.name}, case {t['tcId']}: invalid, but every length is right")
                else:
                    sys.exit(f"unknown file {path.name}")
                if valid and request is None:
                    sys.exit(f"{path.name}, case {t['tcId']}: valid, but a length is wrong")
                yield kind, request


# All cases for ML-KEM-768 in the pinned files, counted in the files themselves, so that none can get lost unnoticed.
SUITES = (("NIST ACVP", acvp_requests, 145), ("Wycheproof", wycheproof_requests, 575))


def run_suite(name, requests, total, check):
    """check(request) gives True, False, or None without an answer. Returns the problems."""
    counts, failed, skipped, problems, controls = Counter(), Counter(), Counter(), [], {}
    for kind, request in requests:
        if request is None:
            skipped[kind] += 1
            continue
        counts[kind] += 1
        controls.setdefault(request[:1], request)
        if check(request) is not True:
            failed[kind] += 1
    for kind in sorted(counts | skipped):
        note = f"; {skipped[kind]} not run: an input of a wrong length, which the C interface cannot take" if skipped[kind] else ""
        print(f"  {kind:34} {counts[kind] - failed[kind]} of {counts[kind]} passed{note}")
        if failed[kind]:
            problems.append(f"{kind}: {failed[kind]} failed")
    if counts.total() + skipped.total() != total:
        problems.append(f"{name}: {counts.total() + skipped.total()} cases instead of {total}")
    # The check itself must be able to fail: one bit of the expected result changed.
    for op, request in controls.items():
        if check(request[:-1] + bytes([request[-1] ^ 1])) is not False:
            problems.append(f"{name}: a wrong expected result passed ({op.decode()})")
    return problems


def main():
    program = subprocess.Popen(sys.argv[1], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    problems = []

    def check(request):
        try:
            program.stdin.write(request)
            program.stdin.flush()
        except OSError:
            return None
        return {b"1": True, b"0": False}.get(program.stdout.read(1))

    for name, requests, total in SUITES:
        problems += run_suite(name, requests(), total, check)
    program.stdin.close()
    if program.wait() != 0:
        problems.append("the test program failed")
    print("\n".join(problems) or "no problems")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
