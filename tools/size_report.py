"""Flash and RAM of the security code and of the bootloader, from the linker maps of the last firmware build.

    python tools/size_report.py [--build firmware/build]
"""
import argparse
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
GROUPS = [  # first match counts; patterns are searched in "<section> <object>"
    ("Session keys, handshake and message buffers", r"^\.bss\.(hs|tp|receiver|key|rot) "),
    ("ML-KEM-768 (mlkem-native)", r"libmlkem\.a"),
    ("X25519 (Monocypher and wrapper)", r"libx25519\.a"),
    ("HKDF and SHA-256 glue", r"lib/kdf/"),
    ("AES-256-CMAC, hardware", r"lib/cmac_hw/"),
    ("AES-256-CMAC, software (benchmark only)", r"lib/cmac_sw/"),
    ("Handshake", r"lib/handshake/"),
    ("Secured frames and freshness", r"lib/(secoc|freshness)/"),
    ("TRNG", r"lib/trng/"),
    ("LMS check", r"lib/lms/"),
    ("Key rotation", r"lib/rotate/"),
    ("Firmware update", r"^\.bss\.upd |lib/(update|image)/|app/port_image"),
    ("Flash driver, for keys and update", r"app/port_flash"),
    ("Key storage and provisioning", r"lib/nvm/|app/port_nvm|lib/cli/parse"),
    ("Hardware port: AES, HASH, RNG", r"app/port_crypto"),
    ("ST drivers for AES, HASH, RNG", r"hal_(aes|hash|rng)\.c|mx_(aes|hash|rng)\.c"),
    ("ISO-TP (transport, needed for the handshake)", r"lib/isotp/"),
]

def sections(map_path):
    """(output section, size, "<section> <object>") of everything linked in."""
    text = map_path.read_text(encoding="utf-8", errors="replace")
    text = text[text.index("Linker script and memory map"):]
    output = None
    pending = None
    for line in text.splitlines():
        if re.match(r"^\.\S+", line):
            output, pending = line.split()[0], None
            continue
        joined = f"{pending} {line.strip()}" if pending else line
        pending = None
        m = re.match(r"^\s*(\.\S+|COMMON)\s+0x[0-9a-f]+\s+(0x[0-9a-f]+)\s+(\S.*)$", joined)
        if m:
            yield output, int(m.group(2), 16), m.group(1) + " " + m.group(3).replace("\\", "/")
        elif re.match(r"^ (\.\S+|COMMON)\s*$", line):
            pending = line.strip()


def report(map_path):
    flash, ram = {}, {}
    for output, size, obj in sections(map_path):
        in_flash = output in (".isr_vector", ".text", ".rodata", ".data", ".ARM.extab", ".ARM.exidx")
        in_ram = output in (".data", ".bss", ".noinit")
        group = next((name for name, pattern in GROUPS if re.search(pattern, obj)), "Everything else")
        flash[group] = flash.get(group, 0) + (size if in_flash else 0)
        ram[group] = ram.get(group, 0) + (size if in_ram else 0)
    print(f"{map_path.name}\n  {'':<46}{'flash':>8}{'static RAM':>12}")
    names = [name for name, _ in GROUPS]
    for name in names:
        print(f"  {name:<46}{flash.get(name, 0):>8}{ram.get(name, 0):>12}")
    print(f"  {'Security code together':<46}{sum(flash.get(n, 0) for n in names):>8}"
          f"{sum(ram.get(n, 0) for n in names):>12}")
    print(f"  {'Everything else':<46}{flash['Everything else']:>8}{ram['Everything else']:>12}")
    print(f"  {'Sum':<46}{sum(flash.values()):>8}{sum(ram.values()):>12}")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    parser.add_argument("--build", type=Path, default=ROOT / "firmware" / "build")
    build = parser.parse_args().build
    for name in ("securecan_a", "securecan_b", "boot_b"):
        report(build / f"{name}.map")


if __name__ == "__main__":
    main()
