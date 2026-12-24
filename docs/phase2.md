# Phase 2: hardware bring-up

Date: 2026-12-24. Two NUCLEO-C562RE boards. Exit check (10 minutes, no lost frames, no bus errors):
**passed**.

Pins and wiring are in `pinout.md`.

## Clock and bit timing

| | |
| --- | --- |
| Clock source | HSE, the board's 24 MHz crystal (20 ppm); the internal HSI is only ±1 % |
| Core and buses | 144 MHz from the PSI, all bus prescalers 1, 4 flash wait states |
| FDCAN kernel clock | HSE directly, 24 MHz, so one time quantum is 41.67 ns |
| USART2 | 921600 baud set, 923077 actual (+0.16 %) |

| Phase | Prescaler | Seg1 | Seg2 | SJW | Quanta per bit | Sample point | Bit rate |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| Nominal | 1 | 37 | 10 | 10 | 48 | 79.2 % | 500 kbit/s, exact |
| Data | 1 | 8 | 3 | 3 | 12 | 75.0 % | 2 Mbit/s, exact |

Transmitter delay compensation is on: offset 8, filter window 0. On the bus the hardware reports a
compensation value (`tdc`) of 12.

Only the identifiers a node asks for are received; everything else is rejected in hardware.

## Building and flashing

The settings live in `firmware/cubemx/securecan.ioc2`, a text file. After changing them, regenerate
(CubeMX2 must not have the project open). Commit first, then delete the old output: CubeMX2 does not
update files that already exist, yet reports success. `git diff` then shows what changed.

```powershell
Remove-Item -Recurse firmware/cubemx/securecan_cmake
cube mx ide-project generate -p D:/workspace/securecan-pq/firmware/cubemx/securecan.ioc2 --format CMake --source include-packs-from-local --remove-board
```

The command leaves a CubeMX2 process running in the background: `cube mx list-running-instances`
shows its port and `cube mx shutdown --port <port>` ends it.

`firmware/CMakeLists.txt` compiles ST's generated files with the pinned GCC 14.3.1. ST's own CMake
files are not used, because they take whichever compiler is on PATH. When another peripheral is
enabled in CubeMX2, add its HAL driver to the list in `firmware/CMakeLists.txt`.

```powershell
cd firmware
$env:Path = (Get-Item 'C:\ST\STM32CubeIDE_*\STM32CubeIDE\plugins\*externaltools.ninja.win32*\tools\bin').FullName + ';' + $env:Path
cmake --preset firmware
cmake --build --preset firmware
```

| Program | Purpose |
| --- | --- |
| `build/link_a.elf` (until Phase 4: `securecan_a.elf`) | Node A: sends a numbered 64-byte frame (ID 0x100, BRS) every 20 ms, checks the echoes |
| `build/link_b.elf` (until Phase 4: `securecan_b.elf`) | Node B: checks each frame and echoes it on 0x101 |
| `build/can_loopback.elf` | FDCAN internal loopback on one board; stays off the bus |

## Software

- `lib/can_link`: sending, a 32-frame receive queue filled by the interrupt, error counters, bus-off
  recovery. Reading the hardware's error count clears it, so `can_link_poll()` adds the readings up.
- `lib/telemetry`: one JSON object per line. It never blocks; if the port cannot keep up, whole lines
  are dropped and counted.
- Both reach the hardware through small ports (`app/port_can.c`, `app/port_uart.c`), which the host
  tests replace with fakes.

The once-per-second `link` line:

| Field | Meaning |
| --- | --- |
| `ms` | Time since start |
| `sent`, `recv` | Frames queued for sending; intact frames received |
| `lost`, `rep`, `restart` | Frame numbers skipped, repeated, or started again from 0 |
| `bad` | Frames with wrong length or content |
| `full`, `ovf`, `hwlost` | Transmit FIFO full; receive queue full; hardware receive FIFO overrun |
| `err`, `last` | CAN protocol errors; latest code (1 stuff, 2 form, 3 ACK, 4 bit-1, 5 bit-0, 6 CRC, +16 in the data phase) |
| `tec`, `rec`, `boff` | Transmit and receive error counters; times bus-off |
| `tdc`, `drop` | Delay compensation value; telemetry lines dropped |

## Results

**Host tests** (`bash tests/run.sh` in WSL): 6 of 6 pass, in the normal and the sanitizer build.

**Internal loopback**, both boards, 64-byte FD frames with BRS:

| | Node A board | Node B board |
| --- | ---: | ---: |
| Frames sent / received intact | 5000 / 5000 | 5000 / 5000 |
| Frame lengths that work (0 to 64 bytes) | 16 of 16 | 16 of 16 |
| Foreign identifier filtered out | yes | yes |
| Bus errors, overruns | 0 | 0 |
| Send to receive, min / max (cycles at 144 MHz) | 51886 / 53276 | 51886 / 53232 |

**Two boards**, `tools/link_test.py`, all counters from start-up:

| | Node A | Node B |
| --- | ---: | ---: |
| Run time | 601 s | 602 s |
| Frames sent | 30051 | 30084 |
| Frames received intact | 30050 | 30084 |
| Lost, repeated or damaged frames | 0 | 0 |
| Bus errors, TEC, REC, bus-off | 0 | 0 |
| Overruns, telemetry lines dropped | 0 | 0 |

Every counter was 0 in all 1203 reports, not only the last. Node A's final report came while the
echo of its latest frame was still on its way; node B's came about a second later, so its totals are
higher. Raw log: `captures/link_20261224_192500.txt` (not in git).

To repeat it: `python tools/link_test.py --sn-a <SN> --port-a COM15 --sn-b <SN> --port-b COM16`, with
the serial numbers from `STM32_Programmer_CLI -l stlink`. It flashes both boards and prints PASSED or
FAILED.

**Bus-off recovery** was tested on the host only in this phase. In Phase 6 it was verified on node A's board
with the CAN transceiver put in standby (see `phase6.md`). Pulling the real cable is still to be done.

## Problem found: missing termination

The first two-board run failed completely: node B received nothing and node A kept going bus-off.
Timing the transceiver directly showed why:

| Sending board | Before | After |
| --- | ---: | ---: |
| TX to RX, recessive to dominant | 0.22 µs | 0.22 to 0.26 µs |
| TX to RX, dominant to recessive | 1.08 µs | 0.21 µs |

"After" is with the 120 Ω termination enabled on both boards (JP9). Without it nothing pulls the bus
back to recessive quickly enough for a 0.5 µs data bit. The transceiver only drives the dominant level.
Internal loopback cannot find this fault, because it uses neither the transceiver nor the cable.
