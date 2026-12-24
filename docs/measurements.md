# Measurements

Every figure comes from the boards; an empty cell has not been measured yet.

Conditions: NUCLEO-C562RE, STM32C562RE at 144 MHz, instruction cache on, GCC 14.3.1 `-O2`.

| Metric | Method | Hardware crypto | Software crypto | Phase |
| --- | --- | ---: | ---: | :---: |
| ML-KEM-768 encapsulate (ms) | DWT cycles / core clock | no hardware for it | 10.47 | 3 |
| ML-KEM-768 decapsulate (ms) | DWT cycles / core clock | no hardware for it | 11.84 | 3 |
| HKDF, 32-byte session key (µs) | DWT cycles / core clock | 38.0 | | 3 |
| SHA-256 of 2240 bytes, about one transcript (µs) | DWT cycles / core clock | 75.3 | | 3 |
| HKDF + transcript hash, median / max (µs) | DWT cycles / core clock | 111.9 / 112.4 | | 5 |
| Peak stack, encapsulate (bytes) | Stack watermark | | 16952 | 3 |
| Peak stack, decapsulate (bytes) | Stack watermark | | 21728 | 3 |
| AES-256-CMAC sign per frame (µs) | DWT cycles / core clock | 4.85 | 11.33 | 3 |
| AES-256-CMAC verify per frame (µs) | DWT cycles / core clock | 5.62 | 11.91 | 3 |
| ISO-TP, 1121 bytes A to B, median / max (ms) | DWT cycles / core clock | | 6.51 / 6.54 | 4 |
| ISO-TP, 1121 bytes B to A, median / max (ms) | DWT cycles / core clock | | 6.47 / 6.50 | 4 |
| ISO-TP, CAN FD frames per 1121-byte message | Counted on both boards | | 19 (18 data, 1 flow control) | 4 |
| Handshake bus transfer, 5 messages, median / max (ms) | Sum of the send times, each until its last frame has left | | 13.41 / 13.44 | 5 |
| CAN FD frames per handshake | Counted on both boards | | 41 | 5 |
| Full handshake, REKEY to CONFIRMED on node A, median / max (ms) | DWT microseconds | | 60.68 / 60.70 | 5 |
| Start of the program to CONFIRMED on node A, median / max (ms) | 1 ms system tick, node B already running | | 62 / 62 | 5 |
| Full handshake, power-up to CONFIRMED (ms) | GPIO toggles, logic analyser | | | 7 |
| Peak stack during handshake (KB) | Stack watermark, both nodes | | 21.6 | 5 |
| Flash used by PQC code (KB) | Linker map | | | 7 |
| End-to-end latency, ADC read to servo update (µs) | GPIO toggles, logic analyser | | | 7 |
| CPU load at 50 frames/s (%) | Idle-loop counter | | | 7 |
| Bus load at 50 frames/s (%) | Bit-time calculation, checked on analyser | | | 7 |
| Attack frames rejected, four attacks of 60 s, PROTECTED (%) | Telemetry counters, 2258 of 2258 | 100 | | 6 |
| Normal frames rejected during the attacks (%) | Freshness counters, 0 of 12101 | 0 | | 6 |
| Verify a received SPEED_CMD, median / max (µs) | DWT cycles / core clock | 6.57 / 15.17 | | 6 |
| Fail-safe after the last valid frame, max of 10 interruptions (ms) | DWT microseconds, node cut off by `CUT` | | 200.0 | 6 |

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

## Phase 5 handshake

Both boards, 2026-12-24, `tools/handshake_test.py`, 100 handshakes started with `REKEY`, log
`captures/handshake_20261224_203304.txt` (not in git). 144 MHz; 500 kbit/s and 2 Mbit/s.

| Step | Median | Min | Max |
| --- | ---: | ---: | ---: |
| Node A, encapsulate (cycles) | 1577851 | 1577753 | 1577967 |
| Node A, decapsulate (cycles) | 1703243 | 1703181 | 1703270 |
| Node A, transcript hash and HKDF (cycles) | 16095 | 16093 | 16150 |
| Node B, encapsulate (cycles) | 1508211 | 1508130 | 1508328 |
| Node B, decapsulate (cycles) | 1773604 | 1773550 | 1773667 |
| Node B, transcript hash and HKDF (cycles) | 16109 | 16105 | 16179 |
| Send HELLO, 33 bytes (µs) | 291 | 287 | 294 |
| Send CT_A, 1121 bytes (µs) | 6500 | 6477 | 6518 |
| Send CT_B, 1089 bytes (µs) | 6347 | 6323 | 6371 |
| Send CONFIRM_A, 9 bytes (µs) | 137 | 135 | 140 |
| Send CONFIRM_B, 9 bytes (µs) | 135 | 132 | 139 |
| All five messages (µs) | 13412 | 13378 | 13436 |
| REKEY to CONFIRMED, node A (µs) | 60683 | 60645 | 60703 |
| HELLO received to CONFIRM_B sent, node B (µs) | 59656 | 59626 | 59678 |

- A send time runs from the call that starts the message until its last frame has left.
- The transcript is 2243 bytes. HKDF and the hash use the HASH block, ML-KEM is software.
- Peak stack: 22128 bytes on each node, for the whole program, from the top of the stack.
- "Start of the program" is where ST's start-up code begins the system tick. Supply ramp-up and the
  reset itself are not included; that needs the logic analyser. Median and max of 20 resets.

## Phase 6 secured link

Both boards, 2026-12-24, `tools/attack_test.py`, logs `captures/attack_20261224_210840.txt` (attacks),
`attack_20261224_211924.txt` (restarts) and `attack_20261224_205547.txt` (interruptions), not in git.

| Node B, verify one frame | Frames | Median (cycles) | Min | Max |
| --- | ---: | ---: | ---: | ---: |
| Accepted | 24879 | 946 | 946 | 2184 |
| `BAD_TAG` | 3316 | 909 | 909 | 959 |
| `STALE` | 1200 | 938 | 938 | 951 |

- The time covers building the MAC input, the CMAC and the counter check. The maximum includes any
  interrupt that arrived, and a second CMAC or clearing the old session during a rekey.
- Peak stack in the attack test: 22136 bytes on each node.
- With the secured frames also on the bus, 100 handshakes took 60.99 ms median, 61.09 ms max from REKEY to
  CONFIRMED on node A (`captures/handshake_20261224_211738.txt`). The Phase 5 figures above are without
  other traffic.
