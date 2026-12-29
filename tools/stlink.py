"""Writes a board through its ST-LINK, for the other tools. Needs STM32_Programmer_CLI on PATH."""
import subprocess
import sys


def programmer(sn, *arguments, verified=False):
    """Connects under reset: a running program could be cut short by its own watchdog."""
    result = subprocess.run(["STM32_Programmer_CLI", "-c", "port=SWD", f"sn={sn}", "mode=UR", *map(str, arguments)],
                            capture_output=True, text=True)
    if result.returncode != 0 or (verified and "verified successfully" not in result.stdout):
        sys.exit(f"STM32_Programmer_CLI failed:\n{result.stdout}{result.stderr}")
    return result.stdout


def write(sn, *arguments):
    """For example write(sn, "program.elf"), or write(sn, "data.bin", "0x08038000"). Checks and restarts."""
    programmer(sn, "-w", *arguments, "-v", "-rst", verified=True)
