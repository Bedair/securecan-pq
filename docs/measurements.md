# Measurements

Every figure comes from the boards; "–" means that the column does not apply.
"Needs logic analyser" has not been measured. 1 KB = 1024 bytes.

Conditions: NUCLEO-C562RE, STM32C562RE at 144 MHz, instruction cache on, GCC 14.3.1 `-O2`.

| Metric | Method | Hardware crypto | Software crypto | Phase |
| --- | --- | ---: | ---: | :---: |
| ML-KEM-768 encapsulate (ms) | DWT cycles / core clock | no hardware for it | 10.47 | 3 |
| ML-KEM-768 decapsulate (ms) | DWT cycles / core clock | no hardware for it | 11.84 | 3 |
| HKDF, 32-byte session key (µs) | DWT cycles / core clock | 38.0 | – | 3 |
| SHA-256 of 2240 bytes, about one transcript (µs) | DWT cycles / core clock | 75.3 | – | 3 |
| HKDF + transcript hash, median / max (µs) | DWT cycles / core clock | 111.9 / 112.4 | – | 5 |
| Peak stack, encapsulate (bytes) | Stack watermark | – | 16952 | 3 |
| Peak stack, decapsulate (bytes) | Stack watermark | – | 21728 | 3 |
| AES-256-CMAC sign per frame (µs) | DWT cycles / core clock | 4.85 | 11.33 | 3 |
| AES-256-CMAC verify per frame (µs) | DWT cycles / core clock | 5.62 | 11.91 | 3 |
| ISO-TP, 1121 bytes A to B, median / max (ms) | DWT cycles / core clock | – | 6.51 / 6.54 | 4 |
| ISO-TP, 1121 bytes B to A, median / max (ms) | DWT cycles / core clock | – | 6.47 / 6.50 | 4 |
| ISO-TP, CAN FD frames per 1121-byte message | Counted on both boards | – | 19 (18 data, 1 flow control) | 4 |
| Handshake bus transfer, 5 messages, median / max (ms) | Sum of the send times, each until its last frame has left | – | 13.41 / 13.44 | 5 |
| CAN FD frames per handshake | Counted on both boards | – | 41 | 5 |
| Full handshake, REKEY to CONFIRMED on node A, median / max (ms) | DWT microseconds | – | 60.68 / 60.70 | 5 |
| Start of the program to CONFIRMED on node A, median / max (ms) | 1 ms system tick, node B already running | – | 62 / 62 | 5 |
| Full handshake, power-up to CONFIRMED (ms) | GPIO toggles, logic analyser | – | needs logic analyser | – |
| Peak stack during handshake (KB) | Stack watermark, both nodes | – | 21.6 | 5 |
| Flash used by PQC code, ML-KEM-768 (KB) | Linker map | – | 9.7 | 7 |
| Flash used by all security code, node A / B (KB) | Linker map, without the software CMAC | 23.0 / 23.3 | – | 7 |
| Static RAM used by all security code, node A / B (KB) | Linker map; the stack comes on top | 8.9 / 9.3 | – | 7 |
| End-to-end latency, pedal read to brake light update (µs) | GPIO toggles, logic analyser | needs logic analyser | needs logic analyser | – |
| Sign a SPEED_CMD at 50 frames/s, median / max (µs) | DWT cycles / core clock | 5.46 / 5.46 | 12.15 / 12.19 | 7 |
| Verify a SPEED_CMD at 50 frames/s, median / max (µs) | DWT cycles / core clock | 7.03 / 7.12 | 14.27 / 15.15 | 7 |
| CPU load at 50 frames/s, node A, mean / max (%) | Idle-loop counter | 0.20 / 0.20 | 0.23 / 0.24 | 7 |
| CPU load at 50 frames/s, node B, mean / max (%) | Idle-loop counter | 0.60 / 0.63 | 0.65 / 0.67 | 7 |
| Bus load at 50 frames/s, calculated (%) | Bit times, without data-dependent stuff bits | 0.70 | 0.70 | 7 |
| Bus load at 50 frames/s, measured (%) | 50 x frame time on a full bus; not checked on an analyser | 0.74 | 0.74 | 7 |
| Highest secured frame rate without loss (frames/s) | Freshness counters; the bus is full | 6765 | 6781 | 7 |
| Secured frame rate without loss, a rekey every 0.5 s (frames/s) | Freshness counters, steps of 500 | 2000 | not measured | 7 |
| Attack frames rejected, four attacks of 60 s, PROTECTED (%) | Telemetry counters, 2260 of 2260 | 100 | – | 6 |
| Normal frames rejected during the attacks (%) | Freshness counters, 0 of 12100 | 0 | – | 6 |
| Verify a received SPEED_CMD, median / max (µs) | DWT cycles / core clock | 6.63 / 16.75 | – | 6 |
| Fail-safe after the last valid frame, max of 10 interruptions (ms) | DWT microseconds, node cut off by `CUT` | 200.0 | – | 7 |
| Fail-safe while node B computes ML-KEM, min / max of 100 (ms) | DWT microseconds, frames stopped by `HOLD` | 200.000 / 200.002 | – | 7 |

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

Both boards, 2026-12-24, `tools/attack_test.py`, log `captures/attack_20261224_222138.txt`
(not in git).

| Node B, verify one frame | Frames | Median (cycles) | Min | Max |
| --- | ---: | ---: | ---: | ---: |
| Accepted | 25436 | 955 | 951 | 2412 |
| `BAD_TAG` | 3320 | 1011 | 895 | 1071 |
| `STALE` | 1200 | 1032 | 917 | 1046 |

- The time covers building the MAC input, the CMAC and the counter check. The maximum includes any
  interrupt that arrived, and a second CMAC or clearing the old session during a rekey.
- Peak stack in the attack test: 22136 bytes on each node.
- With the secured frames also on the bus, 100 handshakes took 60.99 ms median, 61.09 ms max from REKEY to
  CONFIRMED on node A (`captures/handshake_20261224_211738.txt`). The Phase 5 figures above are without
  other traffic.

## Phase 7 load, rate and size

Both boards, 2026-12-25, `tools/measure.py`, log `captures/measure_20261225_153852.txt` (not in git).

| Frames/s asked | Received | Lost | CPU load A (%) | CPU load B (%) |
| ---: | ---: | ---: | ---: | ---: |
| 1000 | 1000.0 | 0 | 1 | 3 |
| 3000 | 3003.3 | 0 | 3 | 6 |
| 5000 | 5000.0 | 0 | 5 | 10 |
| 6500, for 20 s | 6535.9 | 0 | 7.1 | 12.9 |
| As fast as the bus takes them, hardware CMAC | 6765.2 | 0 | 69.2 | 13.4 |
| As fast as the bus takes them, software CMAC | 6781.1 | 0 | 78.5 | 18.1 |
| 2000 and a rekey every 0.5 s, for 20 s | 1907.9 | 0 | 7.0 | 9.5 |
| 2500 and a rekey every 0.5 s | 2380.3 | 6 | 8 | 10 |

- **The bus is the limit, not the crypto.** One secured frame takes 147.8 µs of a full bus. In the full-bus
  rows node A keeps trying to send, which counts as load.
- **During a rekey** node B computes ML-KEM for about 12 ms at a time and the receive queue holds 32 frames.
  At 2500 frames/s it overflows. Fewer frames than asked are received there because node A also stops
  sending while it computes.
- **CPU load** compares the passes of the main loop with those in its quietest 5 ms. Work that also happens
  in a quiet window (polling, the 1 ms tick) is not in it. It includes telemetry.
- **Sign and verify** are slightly slower than in Phase 3: these are the whole steps of the running program,
  with building the MAC input and the counter.

`tools/size_report.py`, from the linker maps, in bytes:

| Part | Flash A | Flash B | Static RAM A | Static RAM B |
| --- | ---: | ---: | ---: | ---: |
| ML-KEM-768 (mlkem-native, C) | 9966 | 9966 | 0 | 0 |
| ST drivers for AES, HASH, RNG | 3976 | 3976 | 120 | 120 |
| Handshake | 2923 | 2839 | 0 | 0 |
| ISO-TP, needed for the handshake | 2312 | 2312 | 0 | 0 |
| Key storage and provisioning | 2179 | 2179 | 3641 | 3641 |
| Hardware port: AES, HASH, RNG | 676 | 676 | 0 | 0 |
| AES-256-CMAC, hardware | 668 | 668 | 0 | 0 |
| HKDF and SHA-256 | 368 | 368 | 0 | 0 |
| Secured frames and freshness | 364 | 707 | 1 | 1 |
| TRNG | 168 | 168 | 4 | 4 |
| Session keys, handshake and message buffers | 0 | 0 | 5372 | 5724 |
| **Security code** | **23600** | **23859** | **9138** | **9490** |
| AES-256-CMAC, software, only for the comparison | 2452 | 2504 | 0 | 0 |
| Everything else | 22208 | 23420 | 9227 | 6261 |

- ML-KEM works on the stack: 22280 bytes peak for the whole program, in the 40 KB reserved for the stack.
  The reserved stack is not in the table.
- The attack code of node A is in "Everything else".

Repeated with this firmware, 2026-12-25 (`captures/attack_20261225_152544.txt`,
`captures/handshake_20261225_152518.txt`):

- Attacks, PROTECTED: 2260 of 2260 rejected, 0 of 12100 normal frames lost.
- 100 handshakes: 61.03 ms median, 61.15 ms max from REKEY to CONFIRMED, with secured frames on the bus.
- Fail-safe while node B is busy: in 21 of 100 trials the main loop was computing. It noticed up to
  209.8 ms after the last frame, but the timer had already acted at 200.0 ms. In an earlier run of 100
  the main loop noticed after up to 212.4 ms (`captures/attack_20261225_150809.txt`).
