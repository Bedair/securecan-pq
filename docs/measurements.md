# Measurements

Every figure comes from the boards; an empty cell has not been measured yet.

Conditions: NUCLEO-C562RE, STM32C562RE at 144 MHz, instruction cache on, GCC 14.3.1 `-O2`.

| Metric | Method | Hardware crypto | Software crypto | Phase |
| --- | --- | ---: | ---: | :---: |
| ML-KEM-768 encapsulate (ms) | DWT cycles / core clock | no hardware for it | 10.47 | 3 |
| ML-KEM-768 decapsulate (ms) | DWT cycles / core clock | no hardware for it | 11.84 | 3 |
| HKDF, 32-byte session key (µs) | DWT cycles / core clock | 38.0 | | 3 |
| SHA-256 of 2240 bytes, about one transcript (µs) | DWT cycles / core clock | 75.3 | | 3 |
| HKDF + transcript hash (µs) | DWT cycles / core clock | | | 5 |
| Peak stack, encapsulate (bytes) | Stack watermark | | 16952 | 3 |
| Peak stack, decapsulate (bytes) | Stack watermark | | 21728 | 3 |
| AES-256-CMAC sign per frame (µs) | DWT cycles / core clock | 4.85 | 11.33 | 3 |
| AES-256-CMAC verify per frame (µs) | DWT cycles / core clock | 5.62 | 11.91 | 3 |
| Handshake bus transfer (ms) | Timestamps at first and last frame | | | 5 |
| Full handshake, power-up to CONFIRMED (ms) | GPIO toggles, logic analyser | | | 5 |
| Peak stack during handshake (KB) | Stack watermark | | | 5 |
| Flash used by PQC code (KB) | Linker map | | | 7 |
| End-to-end latency, ADC read to servo update (µs) | GPIO toggles, logic analyser | | | 7 |
| CPU load at 50 frames/s (%) | Idle-loop counter | | | 7 |
| Bus load at 50 frames/s (%) | Bit-time calculation, checked on analyser | | | 7 |
| Attack frames rejected (%) | Telemetry counters | | | 7 |

## Phase 3 cycle counts

Node A board, 2026-12-24, 100 runs each, `tools/crypto_test.py`, log
`captures/crypto_20261224_195001.txt` (not in git).

| Operation | Median | Min | Max |
| --- | ---: | ---: | ---: |
| ML-KEM-768 encapsulate | 1508159 | 1507449 | 1578448 |
| ML-KEM-768 decapsulate | 1705512 | 1704837 | 1775787 |
| SHA-256 of 2240 bytes | 10844 | 10831 | 11173 |
| HKDF | 5478 | 5478 | 5783 |
| CMAC sign, `cmac_hw` | 698 | 698 | 832 |
| CMAC verify, `cmac_hw` | 810 | 810 | 840 |
| CMAC sign, `cmac_sw` | 1631 | 1631 | 2296 |
| CMAC verify, `cmac_sw` | 1715 | 1715 | 2026 |
| Empty function (measuring overhead, included above) | 13 | 13 | 27 |

- ML-KEM ran with a different official KAT key each time. Encapsulation includes its 32 random bytes
  from the TRNG.
- CMAC is for a 16-byte SPEED_CMD frame: 14 bytes of MAC input (CAN ID, Data ID, payload, freshness)
  and an 8-byte tag, so one AES block. `cmac_hw` includes loading the key for every tag. Preparing the
  subkeys, once per session, is not included.
- `cmac_sw` uses a 1 KB lookup table, a normal fast software AES. A smaller or a constant-time one
  would be slower.
- HKDF has the sizes of the session key derivation: 64-byte salt, 64-byte input, 47-byte info. It
  includes clearing the HASH block afterwards.
- Peak stack is everything below the caller over 20 calls, including any interrupt that arrived.
