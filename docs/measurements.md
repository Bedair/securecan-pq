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
| ISO-TP, 1121 bytes A to B, median / max (ms) | DWT cycles / core clock | | 6.51 / 6.54 | 4 |
| ISO-TP, 1121 bytes B to A, median / max (ms) | DWT cycles / core clock | | 6.47 / 6.50 | 4 |
| ISO-TP, CAN FD frames per 1121-byte message | Counted on both boards | | 19 (18 data, 1 flow control) | 4 |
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

## Phase 4 ISO-TP transfers

Both boards, 2026-12-24, `tools/isotp_test.py`, log `captures/isotp_20261224_200258.txt` (not in git).
500 kbit/s and 2 Mbit/s, 1121-byte messages. Times in cycles at 144 MHz.

| Transfer | Messages | Median | Min | Max | Frames per message |
| --- | ---: | ---: | ---: | ---: | ---: |
| A to B alone | 1000 | 937061 | 933765 | 941234 | 19 |
| B to A alone | 1000 | 932162 | 928606 | 936037 | 19 |
| Both at once, timed on A | 200 | 1937752 | 1934015 | 1944894 | 23 |
| Both at once, timed on B | 200 | 1937830 | 1910085 | 1942486 | 23 |

- The time runs from the call that starts the message until its last frame has left the sender.
- "Alone": no block limit and no minimum gap. "Both at once": flow control after every 4 consecutive
  frames and at least 200 µs between them, so it is slower for that reason too.
- No other traffic was on the bus.
