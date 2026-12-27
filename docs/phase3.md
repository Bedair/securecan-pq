# Phase 3: crypto on target

Date: 2026-12-24. Node A board. Exit check (every vector passes on the board): **passed**.

Timing and stack figures are in `measurements.md`.

## Modules

| Module | What it does |
| --- | --- |
| `lib/trng` | `randombytes()` from the hardware TRNG |
| `lib/cmac_hw` | AES-256-CMAC on the hardware AES block |
| `lib/cmac_sw` | The same functions on a software AES, for the benchmark and host tests |
| `lib/cmac` | The CMAC algorithm both use |
| `lib/kdf` | SHA-256 and HKDF-SHA-256 on the hardware HASH block, HMAC in hardware |
| `lib/secmem` | Clearing secrets, constant-time comparison |
| `lib/metrics` | Median and stack watermark |
| `app/port_crypto.c` | The only file that calls ST's AES, HASH and RNG drivers |

- HAL2 2.2.0 has **no CMAC mode** (only ECB, CBC, CTR, GCM/GMAC and CCM), so CMAC is built on ECB, one
  block at a time.
- `cmac_hw` loads its key for every tag, so two contexts cannot be mixed up.
- After each hash or key derivation the HASH block is reset, because its digest registers would
  otherwise still hold the session key.
- `cmac_sw` is not constant-time (table lookups). The product uses `cmac_hw`.
- `cmac_hw` and `kdf` are not reentrant: call them from the main loop only.

## Random numbers

- The RNG runs with ST's candidate NIST SP 800-90B settings and clock error detection on. The test
  reads the registers back.
- A read counts only if there was no seed error (health tests), no clock error, no timeout and no zero
  word. ST's driver merely notes a clock error and carries on, so the port checks for it itself.
- After a fault: recover and retry, 3 attempts in all. Then the buffer is cleared and
  `randombytes()` returns -1. There is no fallback source.
- Tested on the board by stopping the RNG's clock: `randombytes()` and `mlkem_encaps()` fail with empty
  outputs, and work again once the clock is back. A real seed error cannot be provoked, so that
  path is covered only by the host tests, with a fake generator.
- **No test RNG can get into firmware.** The test-only sources stop with `#error` on ARM (checked with
  the ARM compiler). For the vectors, the board program calls the library's own "encapsulate with given
  randomness" function, so `randombytes()` is always the TRNG.

## Results on the board

| Test | Checks | Result |
| --- | ---: | --- |
| `trng`: settings, 2000 reads without a fault, clock fault and recovery | 8 | pass |
| `sha256`: NIST examples, split at every pair of positions | 1663 | pass |
| `hkdf`: RFC 5869 A.1 to A.3 | 7 | pass |
| `cmac_sw`: NIST SP 800-38B AES-256 examples, every flipped bit rejected | 29 | pass |
| `cmac_hw`: the same checks | 29 | pass |
| `cmac_match`: hardware equals software, 0 to 64 bytes, any alignment, two keys in turn | 261 | pass |
| `mlkem`: the host test's vector, modified ciphertexts, invalid keys, RNG failure | 11 | pass |
| `mlkem_kat`: the library's 100 official KATs, encapsulation and decapsulation | 200 | pass |

- The CMAC, SHA-256 and HKDF vectors were extracted by script from the NIST and RFC documents. NIST's
  third AES-256 CMAC example now has a 20-byte message, not the 40 bytes of the original SP 800-38B.
- The KATs are used only if the generator's output matches the SHA-256 in the library's `META.yml`.
- Host tests: 10 of 10 pass, normal and sanitizer. They run the same vector checks, plus hardware
  faults that cannot be provoked on the board. This found a bug, now fixed: an AES failure in the
  middle of a long message made CMAC write past a buffer.

To repeat it:

```powershell
wsl -e bash tests/run.sh
python tools/crypto_test.py --node A --sn <ST-LINK SN> --port COM15
```

## Changes to the build

- **CubeMX2:** AES, HASH and RNG added to `securecan.ioc2`. No pin changed. The RNG runs from the
  48 MHz HSI/3 clock; core and FDCAN clocks are unchanged. The three blocks are started by our code, so
  a fault can be reported. No key is in the generated code.
- **Stack:** 40 KB instead of ST's 1 KB, which the start-up code enforces. The build makes its own copy
  of ST's linker script with that one value changed.
- **Optimisation:** `-O2` instead of `-Og`, for all programs. Loopback and a 20-second two-board run
  passed again afterwards.
- **Regenerating:** CubeMX2 1.2.0 does not update existing files when generating from the command line,
  not even with `--force --diff overwrite`, and still reports success. Delete the generated folder
  first, as described in `phase2.md`.
