# Facts for the page

Collected on 2026-12-29 from the linker maps, the logs in `captures/` and the documents. Nothing was built or run for it.

- **Source state:** branch `v2.1`, commit `8edc3e4`. The firmware sources are the same as in `b089acc` (branch `v2`).
- **Units:** 1 KB = 1024 bytes. "A / B" means node A / node B. Core clock 144 MHz.
- **Logs** are in `captures/` on the development PC. That folder is git-ignored, so the logs are **not** on GitHub.
- **"Current build"** means the final build with XKCP's Keccak: node A version 204, node B version 207.

## 1. Flash and RAM per module

**Map files:** `firmware/build/securecan_a.map`, `securecan_b.map` (written 2026-12-29 21:06) and `boot_a.map`, `boot_b.map`
(21:01). The map files do not name a commit. They come from the sources of `8edc3e4`, GCC 14.3.1, `-O2` (bootloader `-Os`),
preset `firmware`. The images `securecan_a.bin` and `securecan_b.bin` are byte-identical to the signed ones last installed.

Percentages are of 512 KB flash (524,288 bytes) and 128 KB SRAM (131,072 bytes), for node B.

| Module | Flash, A / B (bytes) | % of flash | Static RAM, A / B (bytes) | % of SRAM |
| --- | ---: | ---: | ---: | ---: |
| ML-KEM-768 with Keccak | 19,490 / 19,490 | 3.72 | 0 / 0 | 0 |
| ... Keccak, XKCP assembly | 10,632 / 10,632 | 2.03 | 0 / 0 | 0 |
| ... the rest, mlkem-native C | 8,858 / 8,858 | 1.69 | 0 / 0 | 0 |
| X25519 (Monocypher) | 5,680 / 5,680 | 1.08 | 0 / 0 | 0 |
| LMS signature check | 1,196 / 1,196 | 0.23 | 0 / 0 | 0 |
| SHA-256 / HKDF, with ST's HASH driver | 2,480 / 2,480 | 0.47 | 68 / 68 | 0.05 |
| AES-256-CMAC in hardware, with ST's AES driver | 1,468 / 1,468 | 0.28 | 32 / 32 | 0.02 |
| AES-256-CMAC in software, only for the benchmark | 2,452 / 2,504 | 0.48 | 0 / 0 | 0 |
| Secured frames and freshness | 364 / 707 | 0.13 | 1 / 1 | 0.00 |
| TRNG, with ST's RNG driver | 1,232 / 1,232 | 0.23 | 24 / 24 | 0.02 |
| Glue between AES, HASH, RNG and our code | 972 / 972 | 0.19 | 0 / 0 | 0 |
| ISO-TP | 2,372 / 2,372 | 0.45 | see buffers | |
| Handshake | 4,195 / 4,067 | 0.78 | see buffers | |
| Key rotation | 5,194 / 5,194 | 0.99 | see buffers | |
| Key storage and provisioning | 2,679 / 2,679 | 0.51 | 3,721 / 3,721 | 2.84 |
| Firmware update | 5,081 / 5,081 | 0.97 | 16 / 16 | 0.01 |
| Flash driver, for keys and update | 576 / 576 | 0.11 | 5 / 5 | 0.00 |
| Buffers and state of the modules above (next table) | 0 / 0 | 0 | 24,160 / 24,512 | 18.70 |
| **Security code together** | **55,431 / 55,698** | **10.62** | **28,027 / 28,379** | **21.65** |
| CAN FD link, without ST's driver | 1,456 / 1,500 | 0.29 | 2,649 / 2,649 | 2.02 |
| Telemetry, commands, load meter | 1,826 / 1,826 | 0.35 | 3,030 / 3,030 | 2.31 |
| Attack demo, node A only | 890 / 0 | 0 | 3,018 / 0 | 0 |
| Application, with the fail-safe | 9,874 / 11,140 | 2.12 | 157 / 1,714 | 1.31 |
| ST HAL and start-up, the rest | 11,681 / 12,573 | 2.40 | 177 / 177 | 0.14 |
| C library | 1,454 / 1,454 | 0.28 | 424 / 424 | 0.32 |
| **Sum of the modules** | **82,612 / 84,191** | **16.06** | **37,482 / 36,373** | **27.75** |

| Buffers and state, node B | Static RAM (bytes) |
| --- | ---: |
| Key rotation | 9,352 |
| ISO-TP message buffers | 5,856 |
| Firmware update | 5,712 |
| Handshake | 2,896 |
| Session keys of the receiver | 696 |

| Totals | Node A | Node B | % of the chip, node B |
| --- | ---: | ---: | ---: |
| **Program in flash** (size of the `.bin`) | **81,312** | **82,720** | **15.78** |
| Bootloader, one copy (the same size on both nodes) | 11,872 | 11,872 | 2.26 |
| Bootloader, both copies, one per flash bank | 23,744 | 23,744 | 4.53 |
| Bootloaders and two slots with an image of this size | 186,368 | 189,184 | 36.08 |
| Static RAM, linker sections `.data` and `.bss` | 37,528 | 36,416 | 27.78 |
| Reserved stack | 40,960 | 40,960 | 31.25 |
| Peak stack measured, current build | 23,368 | 23,400 | 17.85 |

- **For the size of the program use 81,312 / 82,720.** The sum of the modules is about 1.5 KB higher, because the map lists
  equal texts before the linker merges them. `README.md` ("82.2 KB") and `measurements.md` ("82612 / 84191") use the sum.
- The peak stack is the highest value in the logs of the current build. `README.md` gives 23,360 bytes (22.8 KB), the value
  of the handshake and rate tests.
- 512 bytes of heap are reserved by ST's linker script. Our code has no dynamic allocation.

**Bootloader,** 11,872 bytes as `.bin`. By module, from `boot_b.map`:

| Module | Flash (bytes) | Static RAM (bytes) |
| --- | ---: | ---: |
| ST HAL and start-up, the rest | 4,993 | 177 |
| SHA-256, with ST's HASH driver | 1,254 | 68 |
| Boot logic | 1,232 | 1,788 |
| LMS signature check | 1,090 | 0 |
| Image check | 740 | 16 |
| Flash driver | 552 | 5 |
| Glue to the HASH block | 512 | 0 |
| C library | 486 | 424 |
| CAN link, telemetry, board code (linked in, not used for reception) | 552 | 2,613 |
| **Sum** | **11,411** | **5,091** |

Its RAM is free again when the firmware starts.

## 2. Attack tests that were run

### The run with the current build

`tools/attack_test.py`, 2026-12-27, 60 s per line, log **`captures/attack_20261227_150433.txt`**. Recounted from the raw log.
"Accepted" means that node B took the frame as genuine.

| Attack | Attack frames sent | Accepted, PROTECTED | Acted on, PROTECTED | Reason | Accepted, UNPROTECTED | Acted on, UNPROTECTED |
| --- | ---: | ---: | ---: | --- | ---: | ---: |
| `SPOOF`: wrong key | 600 in each mode | **0** | **0** | `BAD_TAG` | 0 | 600 |
| `REPLAY`: old valid frame | 600 in each mode | **0** | **0** | `STALE` | 0 | 600 |
| `TAMPER`: changed payload | 600 in each mode | **0** | **0** | `BAD_TAG` | 0 | 600 |
| `HS_REPLAY`: frames of the previous session | 460 in each mode | **0** | **0** | `BAD_TAG` | 0 | 460 |
| **Together** | **2,260 in each mode** | **0** | **0** | | **0** | **2,260** |
| `HS_REPLAY`: complete handshakes | 46 in each mode | **0** | – | `BAD_CONFIRM` | 0 | – |

- **UNPROTECTED** still checks and reports every frame, but obeys it anyway. So "accepted" is 0 there too. 1,200 of the
  2,260 frames, all of `SPOOF` and `TAMPER`, switched the brake light on.
- **Legitimate frames** sent at the same time (50 per second): 0 of 15,125 lost or refused PROTECTED, 0 of 15,126 UNPROTECTED.

### All runs together

22 logs, `captures/attack_20261224_204850.txt` to `attack_20261227_150433.txt`, over all firmware versions since Phase 6.
13 of them contain the complete set of attacks at 60 s each. Short and stopped runs are included in the sums.

| All 22 logs | PROTECTED | UNPROTECTED |
| --- | ---: | ---: |
| Attack frames sent, counted by node A | 30,690 | 29,863 |
| ... accepted as genuine | **0** | **0** |
| Handshakes replayed | 621 | 621 |
| ... accepted | **0** | **0** |

- How it was checked: no accepted frame carries the speed 1000 that only `SPOOF` and `TAMPER` send, and no counter was accepted
  twice in a session. The sums can be off by a few frames, because node A reports its counter every 250 ms.
- Two complete runs, `attack_20261226_195641` and `..._205818`, were reported as failed: node B had left lines out of its
  telemetry, not accepted an attack or lost a frame (`phase8.md`).
- **Not attacks, but in the logs:** in versions before 2026-12-25 a legitimate frame could be refused as `BAD_TAG` after a restart
  of node B. That was a fault and is fixed (`phase7.md`). Frames that arrive before node B has a session are refused as `NO_SESSION`.

### Attacks on key rotation

`tools/rotate_test.py`, judged by both nodes. Current build: `captures/rotate_20261227_153319.txt`.

| Wrong certificate | Sent | Accepted, A / B | Reason |
| --- | ---: | ---: | --- |
| Forged: signature of another certificate | 4, one of them in a timing test | 0 / 0 | `BAD_SIGNATURE` |
| Replayed: used before | 3 | 0 / 0 | `OLD_VERSION` |
| Wrong node: genuine, for a third node | 3 | 0 / 0 | `WRONG_NODE` |

Attacks with wrong firmware images are in section 3.

### Not run on the boards

| Attack | State |
| --- | --- |
| Forged `REQUEST` | Host tests only: rate limit works, the session stays |
| Counter too far ahead (`TOO_FAR`) | Host tests only |
| Wrong static key, low-order X25519 point, changed handshake messages | Host tests only |
| `HELLO` of the old protocol v1 (downgrade) | Host tests only: ignored |
| Bus flooding, denial of service | **Never tested, no protection** |
| Attack from a separate device on the bus | **Never tested:** the attacker is code inside node A |
| Side channels (power, electromagnetic), physical attacks | **Never tested** |

## 3. Failure cases of the firmware update

### Tested on the boards

`tools/update_test.py`, 2026-12-27. **None of these cases was repeated with the current build.** The latest logs are from an earlier
build of the same day, with images of 88,096 / 89,360 bytes (now 81,312 / 82,720). The current build was tested with successful
updates only, `captures/update_updates_20261227_152759.txt`.

| Case | Tries in the latest run | Result | Log (`captures/update_...`) |
| --- | --- | --- | --- |
| Forged image, signature of another image | 3 per node | Refused, `BAD_SIGNATURE` | `attacks_20261227_125855` |
| Downgrade: genuine signature, lower security version | 3 per node | Refused, `ROLLBACK` | same |
| Image of the other node | 3 per node | Refused, `WRONG_NODE` | same |
| One bit of the image changed | 1 per node | Refused after the download, `BAD_IMAGE` | same |
| ... activated all the same | 1 per node | Refused, `SEQUENCE` | same |
| Signature missing | 1 per node | Refused, `BAD_LENGTH` | same |
| Last block missing | 1 per node | Refused, `SEQUENCE` | same |
| Activation without the brake | 1 per node | Refused, `NOT_STANDSTILL` | same |
| Download interrupted by a restart at a random time | 30, both nodes in turn | 30 of 30: previous image and a session | `download_20261227_125033` |
| Restart at a random time from the activation to just after the confirmation | 20, both nodes in turn | 20 of 20: valid image and a session. 18 new image, 1 back from a trial, 1 previous image | `activation_20261227_125933` |
| Failed trial: the image works but never confirms | 1 per node | Watchdog after 40 s, previous image runs again | `rollback_20261227_125533` |
| Rekey in the middle of a download | With 50 and 2,000 frames/s | Download completes, no legitimate frame lost | `updates_20261227_152759` (current build) |
| Command frames stopped in a download | 14 (current build: 15) | Fail-safe after at most 200.002 ms | `updates_20261227_113910`, `..._152759` |
| Log of security versions erased in one bank | Each bank, each node | Repaired at the next start | No log named in `phase10.md` |

- The attack part was run 4 times, download and rollback 3 times each, the activation 3 times in full. Earlier results are in `phase10.md`.
- **The restarts come from the watchdog inside the chip, not from a power cut.** It can hit at any time, also in a flash write,
  but the supply stays on.

### Tested on the host only (simulated flash and bus)

| Case | Where |
| --- | --- |
| Power fails at **every** single write and erase of a download, an activation and a confirmation | `tests/update`, `tests/image` |
| Every byte of the manifest changed; the signature changed at many places, or all zero | `tests/update`, `tests/image` |
| Wrong hardware ID, image version not higher, impossible size, unknown format | `tests/update`, `tests/image` |
| Signed image cut short, blocks out of order or repeated, pause that is too long | `tests/update` |
| Damaged trust anchor (`NO_ANCHOR`) | `tests/update` |
| Flash that reports an error at each operation | `tests/update` |
| Requests forged or replayed on CAN (counter and CMAC of the messages) | `tests/update` |
| Damaged image in the flash: the bootloader takes the other slot | `tests/image` |
| Security version written in one bank only when the power fails | `tests/image`, `tests/update` |

### Designed, but never tested

| Case | State |
| --- | --- |
| **Real power cut** (supply removed) during an update | Never done |
| Image that crashes or hangs at once in its trial | Same mechanism as the failed trial, but this kind of image was never tried |
| Both slots invalid: the bootloader stays and blinks | Choice tested on the host; never seen on a board |
| Flash read-error handler (NMI) | Has never run: 0 calls in all logs |
| Activation with a hand on the real brake pedal | Not recorded; all tests used the command `BRAKE` of a test build |
| CAN cable pulled in a download | Never done |
| Update of the bootloader or of the trust anchors in the field | Not possible by design, ST-LINK only |

## 4. Measured numbers in README and docs

**Main source:** `docs/measurements.md`. The column "Log" names the file in `captures/`. "Checked" means that the value was
computed again from the raw log for this page.

### Current build

| Handshake | Value | Log |
| --- | ---: | --- |
| `REKEY` to confirmed session, median / max of 100 | 69.39 / 70.24 ms | `handshake_20261227_150358`, checked |
| Program start to confirmed session, 20 resets, without bootloader | 99 ms | same, checked |
| X25519, one operation per node | 10.32 ms | same, checked |
| ML-KEM encapsulate / decapsulate in the handshake | 7.74 / 8.77 ms | same, checked |
| Transcript hash and HKDF, per node | 0.12 ms | same, checked |
| X25519 / ML-KEM / messages / HKDF, both nodes together | 20.6 / 33.0 / 14.0 / 0.24 ms | same, checked |
| CAN FD frames per handshake | 42 | same |
| Node B restarted alone: secured again after | 112 ms | `attack_20261227_150433` |
| Legitimate frames refused as bad or lost in 100 restarts of node B | 0 | `rekey_20261227_151953` |
| Longest pass of the main loop, A / B | 27.94 / 19.76 ms | `handshake_20261227_150358`, checked |

| ML-KEM-768, node B, 100 runs | Portable C | XKCP | Log |
| --- | ---: | ---: | --- |
| Key generation, median / max | 10.06 / 10.55 ms | 7.59 / 8.27 ms | `mlkem_B_20261227_145242` |
| Encapsulate, median / max | 10.45 / 10.94 ms | 7.71 / 8.05 ms | same |
| Decapsulate, median / max | 11.80 / 12.28 ms | 8.75 / 9.09 ms | same |
| Peak stack, key generation / encapsulate / decapsulate | 14,784 / 17,960 / 22,752 bytes | 14,920 / 17,896 / 22,648 bytes | same |
| Rekey, median / max | 81.21 / 82.15 ms | 69.39 / 70.24 ms | `handshake_20261227_153212`, `..._150358` |
| Program start to session | 111 ms | 99 ms | same |
| Highest tested rate without loss, rekey every 0.5 s | 2,750 frames/s | 3,250 frames/s | `measure_20261227_152927`, `..._150107` |
| Highest tested rate without loss, no rekey | 6,500 frames/s | 6,500 frames/s | same |
| Random runs with a different result | – | 0 of 5,000 | `mlkem_B_20261227_145242` |

| Protection at 50 frames/s | Hardware CMAC | Software CMAC | Log |
| --- | ---: | ---: | --- |
| Sign, median | 5.74 µs | 13.81 µs | `measure_20261227_150107`, checked |
| Verify, median | 7.18 µs | 15.56 µs | same, checked |
| CPU load, A / B, mean | 0.29 / 0.71 % | 0.34 / 0.76 % | same; checked: 0.34 / 0.75 in software |
| CPU load, A / B, highest value over 250 ms | 0.64 / 1.01 % | 0.68 / 1.06 % | same, from the log only |
| Frames per second on a full bus, none lost | 6,762.0 | 6,777.7 | same |

| Bus load at 50 frames/s | Value | Source |
| --- | ---: | --- |
| Calculated from the frame length | 0.70 % | Telemetry, `measure_20261227_150107`, checked |
| From the real frame time on a full bus | 0.74 % | `measurements.md`: 147.8 µs per frame |

**Bus load during a rekey or a download has not been measured,** nor has a peak per 10 ms.

| Fail-safe | Value | Log |
| --- | ---: | --- |
| After the last valid frame, 100 random stops and 10 interruptions | 200.000 to 200.002 ms | `attack_20261227_150433`, checked |
| ... of the 100 stops, node B was computing in | 20 | same |

| Key rotation | Value | Log |
| --- | ---: | --- |
| Whole rotation, median / max of 3 | 344 / 344 ms | `rotate_20261227_153319` |
| New ML-KEM and X25519 key pairs on the chip | 18.6 ms | same |
| LMS check H15/W8, HASH block / software, median | 21.26 / 158.14 ms | `crypto_20261227_105103` (Phase 10) |

| Firmware update | Node A | Node B | Log |
| --- | ---: | ---: | --- |
| Whole download, median of 2 | 2,389 ms | 2,984 ms | `update_updates_20261227_152759` |
| Activation to confirmed session, median | 258 ms | 252 ms | same |
| SHA-256 of the image, 82,720 bytes | – | 3.10 ms | same |
| Bootloader, normal start | 28.6 to 28.7 ms | 28.7 to 30.1 ms | `attack_...150433`, `handshake_...150358`, `rotate_...153319`, checked |

| Correctness on the boards | Value | Log |
| --- | ---: | --- |
| ACVP and Wycheproof cases for ML-KEM-768, each board, both variants | 656 of 656 | `mlkem_A_...145242`, `mlkem_B_...145242` |
| Checks of `crypto_test.py` | 4,120 passed | `crypto_A_20261227_145405` |

### From earlier builds, still quoted in README

| Value | Result | Source |
| --- | ---: | --- |
| 10 minutes of traffic, bus errors | 30,051 frames, 0 errors | `phase2.md`, `link_20261224_192500` |
| Static stack prediction / measured, ML-KEM decapsulate | 21,664 / 21,728 bytes | `phase1.md` / `measurements.md` Phase 3 |
| ISO-TP, 1,153 bytes A to B, median | 6.70 ms | `measurements.md` Phase 8, `isotp_20261226_203816` |
| ISO-TP, 2,838 bytes, A to B / B to A, median | 16.18 / 16.09 ms | Phase 10, `isotp_20261227_105014` |
| ISO-TP messages of 2,838 bytes without error | 2,400 | same |
| Rekey before / after preparing X25519 keys ahead | 124.6 / 82.1 ms | `phase8.md` |
| Protocol v1 / v2, rekey median | 61.0 / 82.1 ms | `phase8.md` |
| Protocol v1 / v2, frames per handshake | 41 / 42 | `phase8.md` |
| Protocol v1 / v2, highest tested rate, rekey every 0.5 s | 2,000 / 2,500 frames/s | `phase8.md` |
| Protocol v1 / v2, peak stack | 22,152 / 22,232 bytes | `phase8.md` |
| Protocol v1 / v2, security code in flash, B | 23.3 / 29.6 KB | `measurements.md` |
| Protocol v1 / v2, static RAM for security, B | 9.3 / 9.6 KB | `measurements.md` |
| Protocol v1 / v2, static RAM of the whole program, B | 15.4 / 17.4 KB | `phase8.md` |
| Legitimate frames lost in 22 rotations | 0 | Phase 9, `rotate_20261226_224358` |
| Restarts of node B in a rotation, back with valid keys | 50 of 50, and 20 of 20 while writing | Phase 9, `rotate_20261226_231203`, `..._233310` |
| Legitimate frames lost in 22 downloads | 0 of 3,437 | Phase 10, `update_updates_20261227_113910` |
| Failed trial replaced after, B / A | 40.3 / 39.7 s | Phase 10, `update_rollback_20261227_105555` |
| Key rotation adds: flash / static RAM | 8.6 / 12 KB | `phase9.md` |
| Firmware update adds: flash / static RAM | 7.5 / 6.1 KB | `phase10.md` |

### Only in the docs: single steps

| Value | Result | Source |
| --- | ---: | --- |
| X25519 key pair / shared secret, median | 10.996 / 10.311 ms | `measurements.md` Phase 8 |
| X25519, peak stack | 888 bytes | Phase 8 |
| CMAC alone, hardware, sign / verify | 4.85 / 5.62 µs | Phase 3 |
| CMAC alone, software, sign / verify | 11.33 / 11.91 µs | Phase 3 |
| HKDF, 32-byte key / SHA-256 of 2,240 bytes | 38.0 / 75.3 µs | Phase 3 |
| ISO-TP, 1,121 bytes, A to B / B to A | 6.51 / 6.47 ms | Phase 4 |
| ISO-TP, 2,678 bytes, A to B / B to A | 15.29 / 15.21 ms | Phase 9 |
| LMS check H10/W8, HASH block / software | 22.45 / 166.94 ms | Phase 9 |
| LMS check, peak stack | 448 bytes | Phase 9 |
| Certificate check in slices, A / B | 21.80 / 21.93 ms | Phase 9 |
| Writing and marking a new key set, A / B | 18.64 / 18.77 ms | Phase 9 |
| Update request: signature check and erase, B / A | 100.5 / 94.7 ms | Phase 10 |
| Longest pass of the main loop in a download for B, A / B | 1.65 / 5.81 ms | Phase 10 |
| Longest pass of the main loop in a download for A, A / B | 6.43 / 0.46 ms | Phase 10 |

### Only in the docs: the same measurement through the phases

| | Phase 5 to 7 (v1) | Phase 8b | Phase 9 | Phase 10 | Current |
| --- | ---: | ---: | ---: | ---: | ---: |
| Rekey, median (ms) | 60.68, with traffic 61.03 | 82.11 | 81.17 | 81.23 | 69.39 |
| Program start to session, node A (ms) | 62 | 104 | 106 | 112 | 99 |
| Sign, hardware / software (µs) | 5.46 / 12.15 | 5.42 / 13.60 | 5.45 / 13.47 | 5.47 / 12.88 | 5.74 / 13.81 |
| Verify, hardware / software (µs) | 7.03 / 14.27 | 6.83 / 15.04 | 7.31 / 15.27 | 7.00 / 15.57 | 7.18 / 15.56 |
| CPU load, hardware, A / B (%) | 0.20 / 0.60 | 0.18 / 0.61 | 0.23 / 0.67 | 0.32 / 0.65 | 0.29 / 0.71 |
| Full bus, hardware / software (frames/s) | 6,765 / 6,781 | 6,765 / 6,781 | 6,764.5 / 6,780.4 | 6,759.4 / 6,775.1 | 6,762.0 / 6,777.7 |
| Rate without loss, rekey every 0.5 s (frames/s) | 2,000 | 2,500 | 2,500 | 2,500 | 3,250 |
| Peak stack, A / B (bytes) | 22,280 | 22,232 | 23,376 / 23,376 | 23,464 / 23,504 | 23,368 / 23,400 |
| Download, B / A (ms) | – | – | – | 2,661 / 2,139 | 2,984 / 2,389 |
| Activation to session, B / A (ms) | – | – | – | 257 / 274 | 252 / 258 |

The remaining minimum and maximum values and cycle counts are in the tables of `measurements.md`.

### Never measured

- From pressing the pedal to the brake light, end to end
- Power-up to session including the rise of the supply
- Bus load on an analyser, during a rekey, during a download, or as a peak
- Power consumption

## Points to watch when quoting

1. **Update failure cases** (section 3) were last run with an earlier build, not with the current one.
2. **"Power cut":** say "restart at a random time". The supply was never cut in an update or a rotation.
3. **UNECE R155 / R156, AUTOSAR SecOC, UDS:** the design follows their ideas. There was no assessment and no certification.
4. **Flash size:** 81,312 / 82,720 bytes is the program. The higher numbers in README and `measurements.md` are sums from the map.
5. **CPU load** is a mean from an idle-loop counter, without what the loop also does when it is quiet.
