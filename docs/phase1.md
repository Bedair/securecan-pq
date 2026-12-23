# Phase 1: ML-KEM-768 library on the host

Date: 2026-12-23. No hardware involved. Exit check (KATs green): **passed**.

## Library

| | |
| --- | --- |
| Library | mlkem-native `v2.1.0`, commit `4d69d6b0358e678e3a694ea1bb8404a41770f68e` |
| Location | `firmware/third_party/mlkem-native/`, unmodified subset (see `firmware/third_party/README.md`) |
| Configuration | `firmware/lib/mlkem/mlkem_config.h`: ML-KEM-768 only, portable C, monolithic build |
| Wrapper | `firmware/lib/mlkem/mlkem.h`: `mlkem_encaps()`, `mlkem_decaps()` |

- Key generation is compiled out of the firmware; key pairs are to be made on the PC.
- `randombytes()` is declared but not defined by the module. A build without a random source fails to
  link. The hardware TRNG version comes in Phase 3.
- The host test RNG (`tests/mlkem/test_only_rng.c`) stops with `#error` in an ARM build.
- `mlkem_decaps()` returns OK for a modified ciphertext, with a different secret (FIPS 203 implicit
  rejection). Only the handshake's key confirmation detects it.

## Host tests

Run in WSL: `bash tests/run.sh`. It builds with gcc 13.3.0, once normally and once with the address
and undefined-behaviour sanitizers.

| Test | Checks | Result |
| --- | --- | --- |
| `third_party_unmodified` | SHA-256 of every vendored file | pass |
| `mlkem_vectors` | Wrapper in firmware configuration against the library's ML-KEM-768 vector; fresh randomness; modified ciphertext; invalid keys; RNG failure | pass |
| `mlkem_kat_hash` | The library's own 100-iteration KAT program, output hash against `META.yml` | pass |

All three pass in both builds. With one digit changed in the expected hash and one byte in the
expected secret (on a throwaway copy), all three fail, as they should.

One-off cross-check, not part of this repo: the full v2.1.0 release's own test programs, with the
library's default configuration, passed the NIST ACVP vectors v1.1.0.43 (435 cases) and the Wycheproof
vectors (202 tests) in WSL. Both cover all three ML-KEM parameter sets.

## Stack and code size on the STM32C562

Run on Windows: `python tools/mlkem_report.py`.

**Static analysis of the compiled code, not board measurements.** They do not belong in
`docs/measurements.md`; the stack watermark in Phase 3 gives the real figure.

Compiler: GNU Tools for STM32 14.3.rel1 (GCC 14.3.1), from STM32CubeIDE 2.3.0.
Flags: `-mcpu=cortex-m33 -mthumb -mfpu=fpv5-sp-d16 -mfloat-abi=hard`.

Worst-case stack, bytes:

| | encaps | decaps |
| --- | ---: | ---: |
| `-Os` | 16584 | 21344 |
| `-O2` | 16896 | 21664 |
| `-O3` | 16808 | 21400 |

Flash (code and constants), bytes, linked with `--gc-sections`:

| | encaps only | decaps only | both |
| --- | ---: | ---: | ---: |
| `-Os` | 7800 | 8190 | 8624 |
| `-O2` | 8704 | 9342 | 10048 |
| `-O3` | 10824 | 11838 | 12552 |

No static RAM is used (`.data` and `.bss` are empty).

How to read them:

- Stack is the deepest path in GCC's call graph, from `mlkem_encaps()` / `mlkem_decaps()` down. The
  script stops with an error on recursion, indirect calls or variable-size frames; there are none.
- Not included: the caller's own frames and buffers (keys, ciphertexts), interrupts, and
  `randombytes()`. `memcpy` and `memset` count as 0; in this toolchain they push 8 and 0 bytes.
- Flash includes `memcpy` and `memset`, but not `randombytes()`.
- The spec's risk table quotes 22.6 KB of stack and about 9 KB of code from an earlier analysis;
  these results are close to it.
