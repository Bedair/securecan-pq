#!/usr/bin/env python3
"""Worst-case stack and code size of ML-KEM-768 encaps/decaps on the STM32C562.

Usage: python tools/mlkem_report.py [--toolchain BIN_DIR] [--ninja PATH]

Cross-compiles the firmware's ML-KEM sources and analyses the result statically; no board needed.

Stack: the deepest path through GCC's call graph (-fcallgraph-info=su), using the per-function
frame sizes that -fstack-usage reports. Functions without a frame size (C library, randombytes)
count as 0 and are listed. Recursion, indirect calls and variable-size frames are errors,
because the bound would then not hold.

Code size: text + data + bss of an ELF linked with --gc-sections from the given entry points.
"""
import argparse
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SOURCE_DIR = ROOT / "tests" / "target_report"
BUILD_DIR = SOURCE_DIR / "build"
OPT_LEVELS = ("Os", "O2", "O3")
ENTRIES = ("mlkem_encaps", "mlkem_decaps")
CUBEIDE_PLUGINS = "STM32CubeIDE_*/STM32CubeIDE/plugins"
EXE = ".exe" if os.name == "nt" else ""


def version_key(path):
    return [int(n) for n in re.findall(r"\d+", str(path))]


def find_ninja():
    """Prefer STM32CubeIDE's copy, then PATH."""
    found = Path("C:/ST").glob(f"{CUBEIDE_PLUGINS}/*externaltools.ninja*/tools/bin/ninja{EXE}")
    path = max(found, key=version_key, default=None) or shutil.which("ninja")
    if not path:
        sys.exit("error: ninja not found; pass --ninja")
    return Path(path)


def run(*cmd):
    result = subprocess.run([str(c) for c in cmd], capture_output=True, text=True)
    if result.returncode != 0:
        sys.exit(f"error: {cmd[0]} failed\n{result.stdout}{result.stderr}")
    return result.stdout


def build(toolchain, ninja):
    """Build and return the compiler used. The toolchain file finds it and checks its version."""
    options = [f"-DARM_TOOLCHAIN_BIN={toolchain.as_posix()}"] if toolchain else []
    run("cmake", "-S", SOURCE_DIR, "-B", BUILD_DIR, "-G", "Ninja", "--fresh",
        f"-DCMAKE_MAKE_PROGRAM={ninja.as_posix()}",
        f"-DCMAKE_TOOLCHAIN_FILE={(ROOT / 'firmware/cmake/arm-none-eabi.cmake').as_posix()}",
        *options)
    run("cmake", "--build", BUILD_DIR, "--clean-first")
    cache = (BUILD_DIR / "CMakeCache.txt").read_text()
    return Path(re.search(r"^ARM_GCC:\w+=(.+)$", cache, re.MULTILINE)[1])


def load_call_graph(opt):
    """Return ({function: frame bytes}, {function: set of callees}) for one build."""
    ci_files = list((BUILD_DIR / "CMakeFiles" / f"mlkem_{opt}.dir").rglob("*.ci"))
    if len(ci_files) != 2:
        sys.exit(f"error: expected 2 call graph files for {opt}, found {len(ci_files)}")
    frames, calls = {}, {}
    # A static function is titled "file:name", a global or external one just "name".
    for ci in ci_files:
        text = ci.read_text()
        for title, label in re.findall(r'node: \{ title: "([^"]*)" label: "([^"]*)"', text):
            usage = re.search(r"(\d+) bytes \(([^)]*)\)", label)
            if usage:
                # "ignoring_inline_asm" is safe here: the library's portable build only has empty
                # asm statements (compiler barriers), which cannot use stack.
                if usage[2] not in ("static", "static,ignoring_inline_asm"):
                    sys.exit(f"error: {title} has a variable-size frame ({usage[2]})")
                frames[title] = int(usage[1])
        for source, target in re.findall(
                r'edge: \{ sourcename: "([^"]*)" targetname: "([^"]*)"', text):
            if target == "__indirect_call":
                sys.exit(f"error: {source} makes an indirect call")
            calls.setdefault(source, set()).add(target)
    return frames, calls


def worst_path(function, frames, calls, active=()):
    """Return (bytes, [functions]) for the deepest path starting at function."""
    if function in active:
        sys.exit(f"error: recursion through {function}")
    best = (0, [])
    for callee in sorted(calls.get(function, ())):
        best = max(best, worst_path(callee, frames, calls, (*active, function)),
                   key=lambda path: path[0])
    return frames.get(function, 0) + best[0], [function, *best[1]]


def reachable(function, calls, seen=None):
    seen = set() if seen is None else seen
    if function not in seen:
        seen.add(function)
        for callee in calls.get(function, ()):
            reachable(callee, calls, seen)
    return seen


def linked_size(size_tool, opt, probe):
    output = run(size_tool, BUILD_DIR / f"probe_{opt}_{probe}")
    text, data, bss = map(int, output.splitlines()[1].split()[:3])
    return text, data, bss


def short(name):
    return name.rsplit(":", 1)[-1]


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--toolchain", type=Path, help="directory with arm-none-eabi-gcc 14.3.1")
    parser.add_argument("--ninja", type=Path, help="path to ninja")
    args = parser.parse_args()

    gcc = build(args.toolchain, args.ninja or find_ninja())
    size_tool = gcc.with_name(f"arm-none-eabi-size{EXE}")

    print(f"Compiler: {run(gcc, '--version').splitlines()[0]}")
    print("\nStack, worst case (bytes)")
    print(f"{'':6}{'encaps':>10}{'decaps':>10}")
    details = []
    externals = set()
    for opt in OPT_LEVELS:
        frames, calls = load_call_graph(opt)
        totals = []
        for entry in ENTRIES:
            if entry not in frames:
                sys.exit(f"error: {entry} is missing from the {opt} call graph")
            total, path = worst_path(entry, frames, calls)
            totals.append(total)
            details.append(f"-{opt} {entry}: " + " > ".join(
                f"{short(f)} {frames[f]}" if f in frames else f"{short(f)} ?" for f in path))
            externals |= {f for f in reachable(entry, calls) if f not in frames}
        print(f"-{opt:5}{totals[0]:>10}{totals[1]:>10}")
    print(f"Counted as 0: {', '.join(sorted(externals))}")

    print("\nFlash, code + constants (bytes)")
    print(f"{'':6}{'encaps':>10}{'decaps':>10}{'both':>10}{'RAM':>10}")
    for opt in OPT_LEVELS:
        sizes = {p: linked_size(size_tool, opt, p) for p in ("encaps", "decaps", "both")}
        flash = [sizes[p][0] + sizes[p][1] for p in ("encaps", "decaps", "both")]
        ram = sizes["both"][1] + sizes["both"][2]
        print(f"-{opt:5}" + "".join(f"{n:>10}" for n in (*flash, ram)))

    print("\nDeepest paths (function, frame bytes)")
    print("\n".join(details))


if __name__ == "__main__":
    main()
