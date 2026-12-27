# Phase 11: Faster Keccak with XKCP

Date: 2026-12-27. All figures come from the boards. All host and board tests **passed**, NIST ACVP and Wycheproof
included.

Much of ML-KEM's time goes into Keccak. It now runs in XKCP's ARMv7-M assembly. All other ML-KEM code is
mlkem-native's portable C, unchanged. One build option goes back to the library's portable Keccak.

**Tried and removed:** pqm4's Cortex-M4 assembly for the arithmetic (NTT, base multiplication, reductions). Its files carry no
clear licence, so they are not in this repository. For reference, together with XKCP it reached 6.81 ms for key generation, 6.51 ms for
encapsulation and 7.09 ms for decapsulation (medians).

## Is there SHA-3 in the hardware?

**No.** RM0522, chapter 29: the HASH block of the STM32C562 supports SHA-1, SHA2-224 and SHA2-256 (the STM32C59x/5A3 also SHA2-384 and
SHA2-512). No STM32C5 has SHA-3 or SHAKE, and ST's header for the chip has only the two algorithm bits for SHA-1 and SHA-2.
So Keccak stays in software, and there is no hardware speed to compare with.

## Sources

| Part | Source | Commit | Licence |
| --- | --- | --- | --- |
| Keccak-f[1600] and access to its state | XKCP, `KeccakP-1600-inplace-32bi-armv7m-le-gcc.s` | `79847d2922fff4470ca640dfa9de4fd9ea8be43a` | CC0-1.0, in the file |
| ML-KEM itself | mlkem-native v2.1.0, as before | `4d69d6b0358e678e3a694ea1bb8404a41770f68e` | Apache-2.0 OR ISC OR MIT |

All files are byte-identical copies in `firmware/third_party/`. A host test checks their SHA-256.

## How it fits together

`firmware/lib/mlkem/m33/` is our glue, two small headers:

| File | Connects |
| --- | --- |
| `mlkem_m33_fips202.h` | mlkem-native's FIPS 202 interface with XKCP's functions |
| `mlkem_m33_zero.h` | mlkem-native's hook for wiping memory with a loop that writes 32 bytes at a time |

- **Build option:** `SECURECAN_XKCP_KECCAK`, ON by default. The preset `portable` sets it to OFF and builds in `build-portable/`.
- **Keccak keeps its state bit-interleaved.** In the fourfold hashing, which is most of the work, the library lets the backend convert
  only what goes in and out. A single hash converts the whole state at each permutation, about 3000 cycles.
- **Wiping memory** belongs to the same option. The C library's `memset()` writes byte by byte, and ML-KEM wipes every intermediate
  value. Our loop saved 242,000 cycles per encapsulation when it was added. Everything is still wiped.

## Constant time

| Checked | How | Result |
| --- | --- | --- |
| The assembly | Every conditional branch, `IT` block, division and register-indexed access in the disassembly | Branches only on loop counters, lengths and offsets. No `IT`, no division, no access whose address depends on data |
| Each of the 4 backend functions, with the glue | 1000 inputs each, random, all zero and all one, without interrupts | Always the same number of cycles |
| Encapsulation | 100 random messages to one public key | Always the same |
| Decapsulation | 100 genuine and 100 wrong ciphertexts; 100 different secret keys beside one public key | Always the same, for all 300 |

- Measured on both boards. The same holds for the portable build. The library's own C code is written for constant time and is not changed.
- **Not constant, and need not be:** sampling the matrix depends on the public seed. So the time differs from one public key to the next.
- **Not covered:** power and electromagnetic side channels.

## Measurements

ML-KEM on node B: 100 runs, a new key in each, random numbers included, both variants in the same program. The rest: the whole
firmware on both boards, once with each build.

| | Portable C | XKCP |
| --- | ---: | ---: |
| Key generation, median / max (ms) | 10.06 / 10.55 | **7.59 / 8.27** |
| Encapsulation, median / max (ms) | 10.45 / 10.94 | **7.71 / 8.05** |
| Decapsulation, median / max (ms) | 11.80 / 12.28 | **8.75 / 9.09** |
| Handshake: REKEY to CONFIRMED, node A, median / max of 100 (ms) | 81.21 / 82.15 | **69.39 / 70.24** |
| Start of the program to session, node A, 20 resets, without the bootloader (ms) | 111 | **99** |
| Longest pass of the main loop, node B (ms) | 22.48 | **19.76** |
| Longest pass of the main loop, node A (ms) | 33.90 | **27.94** |
| Highest tested rate without loss, a rekey every 0.5 s (frames/s) | 2750 | **3250** |
| ... first tested rate with a loss | 3000 | 3500 |
| Highest tested rate without loss, no rekey (frames/s) | 6500 | 6500 |
| Flash, node A / node B (bytes) | 73940 / 75519 | 82612 / 84191 |
| ... of it ML-KEM | 10818 | 19490 |
| Static RAM, node A / node B (bytes) | 37482 / 36373 | 37482 / 36373 |
| Peak stack of the firmware, node B (bytes) | 23464 | 23360 |
| Peak stack, key generation / encapsulation / decapsulation (bytes) | 14784 / 17960 / 22752 | 14920 / 17896 / 22648 |

- **ML-KEM is 1.33 to 1.36 times as fast, for 8.5 KB of flash.** XKCP's rounds are unrolled.
- **X25519 is the longest single step:** 10.3 ms. It is portable C.
- **Random numbers cost about 0.7 ms per 32 bytes** in both variants. That is the hardware generator, not ML-KEM.
- **Rates with rekeys** are what node A was asked to send. While it computes it sends less: 2944 frames/s arrived at 3250.

## Tests

| Test | Build | Result |
| --- | --- | --- |
| Host: 32 tests, normal and with the sanitizers | Portable | Passed |
| Host: ACVP and Wycheproof, ML-KEM-768 | Portable | 656 of 656 |
| Boards: 100 official KATs, 3 checks each | Both, on both boards | 300 of 300 |
| Boards: ACVP and Wycheproof, ML-KEM-768 | Both, on both boards | **656 of 656** |
| Node B: random key generation, encapsulation and decapsulation, XKCP against portable | Both | **5000 runs, 0 differences** |
| Node A: all other vectors (`crypto_test.py`) | XKCP | Passed |
| 100 handshakes, and 20 resets of node A | Both | All confirmed, each of the 100 at the first try |
| Four attacks of 60 s, PROTECTED | XKCP | 2260 of 2260 attack frames rejected, no legitimate frame lost |
| 100 restarts of node B | XKCP | No legitimate frame refused as bad or lost |
| Key rotation of both nodes, wrong certificates, restarts in a rotation | XKCP | Passed, no legitimate frame lost, 344 ms at most |
| Firmware update of both nodes | XKCP | 4 updates, 2 of each node, no legitimate frame lost |

**ACVP and Wycheproof,** the same on the PC and on each board:

| ML-KEM-768 | Passed | Not run |
| --- | ---: | ---: |
| ACVP: key generation | 25 of 25 | – |
| ACVP: encapsulation | 50 of 50 | – |
| ACVP: decapsulation, 10 of them from a seed | 30 of 30 | – |
| ACVP: checks of encapsulation and decapsulation keys | 40 of 40 | – |
| Wycheproof: key generation from a seed | 100 of 100 | – |
| Wycheproof: encapsulation | 245 of 245 | 20 |
| Wycheproof: decapsulation from a seed | 161 of 161 | 40 |
| Wycheproof: decapsulation with an expanded key | 5 of 5 | 4 |

- **The 64 cases not run have an input of a wrong length.** Our C interface takes arrays of fixed length, so such an input cannot be
  passed to it. In the firmware the ISO-TP and handshake layers refuse a wrong length before ML-KEM.
- **Guards of the test itself:** the number of cases is compared with the number in the files, and for each kind of request one case
  with one wrong bit in the expected result must fail.
- **Vectors** are in `tests/vectors/`, with source, commit, licence and SHA-256 of every file (`tests/vectors/README.md`).
- A first run of the rotation test with only 5 restarts was reported as failed: none of them led back to the old keys, which the test
  asks for. Nothing else was wrong. The run in the table had 20 restarts at any time and 10 while writing.

Logs in `captures/`: `mlkem_A_20261227_145242`, `mlkem_B_20261227_145242`, `crypto_A_20261227_145405`, `attack_20261227_150433`,
`rekey_20261227_151953`, `rotate_20261227_153319`, `update_updates_20261227_152759`, `measure_20261227_150107` and
`handshake_20261227_150358` (XKCP), `measure_20261227_152927` and `handshake_20261227_153212` (portable).

## Limits

- **The assembly is written for ARMv7-M.** The Cortex-M33 runs the same instructions. That it gives the right results here rests on the tests above.
- **We know of no formal proof for the XKCP file.**
- `docs/phase10.md` has the follow-ups to Phase 10: the state of both banks, the untested flash error handler, and `crypto_test.py`.

## Try it

```powershell
cd firmware
cmake --preset firmware; cmake --build --preset firmware     # Keccak from XKCP
cmake --preset portable; cmake --build --preset portable     # portable C, in build-portable/
cd ..
python tools/mlkem_test.py --node A --sn <SN> --port COM15 --runs 5000   # both variants on one board, about 8 minutes
python tools/mlkem_test.py --node A --sn <SN> --port COM15 --parts vectors   # KATs, ACVP and Wycheproof only, under 2 minutes

# system tests with the portable build
$env:SECURECAN_BUILD = "build-portable"; python tools/handshake_test.py --sn-a <SN> --port-a COM15 --sn-b <SN> --port-b COM16
```
