"""Puts bootloader, trust anchor for firmware and a first signed image onto both boards, through the ST-LINK.

    python tools/install.py --sn-a <ST-LINK SN> --sn-b <ST-LINK SN> [--image-a bench_a.bin] [--security 2]
                             [--reset-security]

Needed once per board, and after a program that needs no bootloader (crypto_test, isotp_a/b, link_a/b,
can_loopback). Later images go over the serial port and CAN: tools/update.py. Keys, the trust anchor for key
certificates and the log of security versions stay as they are. A new board needs tools/provision.py afterwards.
--reset-security clears that log, after a test that has raised it: only the ST-LINK can.

The same bootloader goes into both flash banks, because a bank swap exchanges it too. The image goes into the
first bank, already marked as confirmed; the other bank's slot becomes empty.
Build the firmware first (firmware/CMakeLists.txt). The LMS key for firmware is made once, in keys/lms_firmware/
(tools/lms_signer.py). Needs STM32_Programmer_CLI on PATH.
"""
import argparse
import struct
import sys
import tempfile
import time
from pathlib import Path

from lms_signer import FIRMWARE_FOLDER, Signer, SignerError, anchor_page
from stlink import programmer, write
from update import BUILD, DEFAULT_SECURITY, PACKAGES, UpdateError, load_package, make_package, read_image

BANKS = (0x08000000, 0x08040000)
ANCHOR_AT, SLOT_AT, MARKS_AT, IMAGE_AT = 0x3F80, 0x4000, 0x4700, 0x6000  # firmware/app/port_flash.h, lib/image/image.h
MARKS = b"SecureCAN compl1" + b"SecureCAN activ1" + b"SecureCAN start1" + b"SecureCAN confi1"
OTHER_SLOT_PAGE = 32 + 2  # counted over both banks
LOG_PAGES = 27, 32 + 27


def padded(data):
    return data + b"\xff" * (-len(data) % 16)


def intel_hex(parts):
    """[(address, bytes)] as an Intel HEX file, so that places between the parts stay erased."""
    def record(kind, address, data):
        body = bytes([len(data), address >> 8 & 0xFF, address & 0xFF, kind]) + data
        return f":{(body + bytes([-sum(body) & 0xFF])).hex().upper()}\n"

    lines, high = [], None
    for start, data in parts:
        for i in range(0, len(data), 16):
            address = start + i
            if address >> 16 != high:
                high = address >> 16
                lines.append(record(4, 0, high.to_bytes(2, "big")))
            lines.append(record(0, address & 0xFFFF, data[i:i + 16]))
    return "".join(lines) + record(1, 0, b"")


def logged_security(sn):
    """The highest version in the logs of both banks (lib/image/image.c), which the node goes by."""
    highest = 0
    with tempfile.TemporaryDirectory() as folder:
        for page in LOG_PAGES:
            path = Path(folder) / f"{page}.bin"
            programmer(sn, "-u", hex(BANKS[0] + page * 0x2000), "0x2000", path)
            for magic, version, inverted, _ in struct.iter_unpack("<4sIII", path.read_bytes()):
                if magic == b"SCQV" and version ^ inverted == 0xFFFFFFFF:
                    highest = max(highest, version)
    return highest


def install(node, sn, package, anchor):
    boot = padded((BUILD / f"boot_{node.lower()}.bin").read_bytes())
    if len(boot) > ANCHOR_AT:
        sys.exit("the bootloader is too big")
    header = padded(package.signed)
    if len(header) > MARKS_AT - SLOT_AT:
        sys.exit("the manifest is too big")
    parts = [(bank + offset, data) for bank in BANKS for offset, data in ((0, boot), (ANCHOR_AT, padded(anchor)))]
    parts += [(BANKS[0] + SLOT_AT, header.ljust(1696, b"\0")), (BANKS[0] + MARKS_AT, MARKS),
              (BANKS[0] + IMAGE_AT, package.image)]
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / "install.hex"
        path.write_text(intel_hex(sorted(parts)), encoding="ascii")
        if "SWAP_BANK    : 0x0" not in programmer(sn, "-ob", "displ"):
            programmer(sn, "-ob", "SWAP_BANK=0")
        programmer(sn, "-e", OTHER_SLOT_PAGE)
        write(sn, path)
    print(f"node {node}: bootloader ({len(boot)} bytes) in both banks, image version {package.version} "
          f"(security version {package.security}, {len(package.image)} bytes)", flush=True)


def install_image(node, sn, name, security=DEFAULT_SECURITY, reset_security=False):
    """Signs the image, unless it is the one that was signed last for this node. Never below the node's own limit."""
    if not reset_security:
        security = max(security, logged_security(sn))
    image = read_image(name)
    package = load_package(f"{node}_latest.bin") if (PACKAGES / f"{node}_latest.bin").is_file() else None
    if package is None or package.image != image or package.security != security:
        package = make_package(node, image, security=security)
    with Signer(FIRMWARE_FOLDER) as signer:
        anchor = anchor_page(b"SCQF", signer.public_key)
    install(node, sn, package, anchor)
    if reset_security:  # only now: the image before would write its own version again
        programmer(sn, "-e", *LOG_PAGES, "-rst")


def install_build(node, sn):
    """For the test tools: the firmware of the last build. Another test may be signing for the other board just now."""
    for left in range(30, -1, -1):
        try:
            return install_image(node, sn, f"securecan_{node.lower()}.bin")
        except SignerError:
            if left == 0:
                raise
            time.sleep(2)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    for node in "ab":
        parser.add_argument(f"--sn-{node}", required=True)
        parser.add_argument(f"--image-{node}", default=f"securecan_{node}.bin")
    parser.add_argument("--security", type=int, default=DEFAULT_SECURITY)
    parser.add_argument("--reset-security", action="store_true")
    args = parser.parse_args()
    try:
        if not FIRMWARE_FOLDER.exists():
            print("making the LMS key for firmware, some minutes ...", flush=True)
            Signer.create(FIRMWARE_FOLDER, "firmware")
        for node, sn, name in (("A", args.sn_a, args.image_a), ("B", args.sn_b, args.image_b)):
            install_image(node, sn, name, args.security, args.reset_security)
    except (SignerError, UpdateError) as error:
        sys.exit(f"Not installed: {error}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
