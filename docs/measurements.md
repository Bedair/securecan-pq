# Measurements

Every figure comes from the boards; "–" means that the column does not apply.
"Needs logic analyser" has not been measured. 1 KB = 1024 bytes.

**Phase 8 introduced protocol v2** (hybrid X25519 + ML-KEM-768). Rows marked v1 are from ML-KEM-768 alone; the
current values are the rows marked v2 and the sections on Phase 8b, 9, 10 and 11 at the end.

Conditions: NUCLEO-C562RE, STM32C562RE at 144 MHz, instruction cache on, GCC 14.3.1 `-O2`.

| Metric | Method | Hardware crypto | Software crypto | Phase |
| --- | --- | ---: | ---: | :---: |
| ML-KEM-768 encapsulate (ms) | DWT cycles / core clock | no hardware for it | 10.47 | 3 |
| ML-KEM-768 decapsulate (ms) | DWT cycles / core clock | no hardware for it | 11.84 | 3 |
| X25519 key pair, median / max (ms) | DWT cycles / core clock | no hardware for it | 10.996 / 10.998 | 8 |
| X25519 shared secret, median / max (ms) | DWT cycles / core clock | no hardware for it | 10.311 / 10.312 | 8 |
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
| Handshake bus transfer, 5 messages, v1, median / max (ms) | Sum of the send times, each until its last frame has left | – | 13.41 / 13.44 | 5 |
| Handshake bus transfer, 5 messages, v2, median / max (ms) | The same | – | 14.18 / 14.23 | 8b |
| CAN FD frames per handshake, v1 | Counted on both boards | – | 41 | 5 |
| CAN FD frames per handshake, v2 | Counted on both boards | – | 42 | 8 |
| Full handshake, REKEY to CONFIRMED on node A, v1, median / max (ms) | DWT microseconds | – | 60.68 / 60.70 | 5 |
| Full handshake, REKEY to CONFIRMED on node A, v2, median / max (ms) | DWT microseconds | – | 82.11 / 82.29 | 8b |
| Longest pass of the main loop in a handshake, v2, node A / B (ms) | DWT cycles / core clock | – | 33.52 / 21.65 | 8b |
| Start of the program to CONFIRMED on node A, v1, median / max (ms) | 1 ms system tick, node B already running | – | 62 / 62 | 5 |
| Start of the program to CONFIRMED on node A, v2, median / max (ms) | The same | – | 104 / 104 | 8b |
| Full handshake, power-up to CONFIRMED (ms) | GPIO toggles, logic analyser | – | needs logic analyser | – |
| Peak stack during handshake, v1 / v2 (KB) | Stack watermark, both nodes | – | 21.6 / 21.7 | 5, 8b |
| Flash used by PQC code, ML-KEM-768 (KB) | Linker map | – | 9.7 | 7 |
| Flash used by X25519 (KB) | Linker map | – | 5.5 | 8 |
| Flash used by all security code, v1, node A / B (KB) | Linker map, without the software CMAC | 23.0 / 23.3 | – | 7 |
| Flash used by all security code, v2, node A / B (KB) | Linker map, without the software CMAC | 29.4 / 29.6 | – | 8b |
| Static RAM used by all security code, v1, node A / B (KB) | Linker map; the stack comes on top | 8.9 / 9.3 | – | 7 |
| Static RAM used by all security code, v2, node A / B (KB) | The same | 9.3 / 9.6 | – | 8b |
| Static RAM of the SPEED_CMD receive ring, node B (bytes) | Difference between two builds | 1688 | – | 8b |
| Flash used by all security code with key rotation, node A / B (KB) | Linker map, without the software CMAC | 38.1 / 38.3 | – | 9 |
| Static RAM used by all security code with key rotation, node A / B (KB) | Linker map; the stack comes on top | 21.3 / 21.6 | – | 9 |
| LMS signature check, H10/W8, median / max (ms) | DWT cycles / core clock | 22.45 / 23.68 | 166.94 / 176.10 | 9 |
| ML-KEM-768 key pair with the TRNG, median / max (ms) | DWT cycles / core clock | no hardware for it | 10.06 / 11.03 | 9 |
| New static keys on the chip, both kinds, median / max (ms) | DWT cycles / core clock | – | 21.11 / 21.60 | 9 |
| Whole key rotation, median / max of 22 (ms) | Clock of the PC | 344 / 360 | – | 9 |
| Legitimate frames lost in 22 key rotations at 50 frames/s | Freshness counters | 0 | – | 9 |
| ISO-TP, 2678 bytes, A to B / B to A, median (ms) | DWT cycles / core clock | – | 15.29 / 15.21 | 9 |
| LMS signature check, H15/W8, median / max (ms) | DWT cycles / core clock | 21.26 / 22.49 | 158.14 / 167.30 | 10 |
| Bootloader, normal start (ms) | DWT microseconds, two starts of an activation | 28 to 30 | – | 10 |
| Bootloader size, flash (KB) | Linker map | 11.6 | – | 10 |
| Firmware download to node B over CAN, 73664 bytes, median / max (ms) | Clock of the PC | 2661 / 2680 | – | 10 |
| Firmware download to node A over UART, 72416 bytes, median / max (ms) | Clock of the PC | 2139 / 2150 | – | 10 |
| SHA-256 of a whole image, 73664 bytes, median / max (ms) | DWT cycles / core clock | 2.76 / 2.77 | – | 10 |
| Activation to confirmed session, node B, median / max (ms) | Clock of the PC | 257 / 263 | – | 10 |
| Activation to confirmed session, node A, median / max (ms) | Clock of the PC | 274 / 283 | – | 10 |
| Legitimate frames lost in 22 firmware downloads at 50 frames/s | Freshness counters | 0 of 3437 | – | 10 |
| Flash used by all security code with updates, node A / B (KB) | Linker map, without the software CMAC | 45.5 / 45.8 | – | 10 |
| Static RAM used by all security code with updates, node A / B (KB) | Linker map; the stack comes on top | 27.4 / 27.7 | – | 10 |
| End-to-end latency, pedal read to brake light update (µs) | GPIO toggles, logic analyser | needs logic analyser | needs logic analyser | – |
| Sign a SPEED_CMD at 50 frames/s, median / max (µs) | DWT cycles / core clock | 5.46 / 5.46 | 12.15 / 12.19 | 7 |
| Verify a SPEED_CMD at 50 frames/s, median / max (µs) | DWT cycles / core clock | 7.03 / 7.12 | 14.27 / 15.15 | 7 |
| CPU load at 50 frames/s, node A, mean / max (%) | Idle-loop counter | 0.20 / 0.20 | 0.23 / 0.24 | 7 |
| CPU load at 50 frames/s, node B, mean / max (%) | Idle-loop counter | 0.60 / 0.63 | 0.65 / 0.67 | 7 |
| Bus load at 50 frames/s, calculated (%) | Bit times, without data-dependent stuff bits | 0.70 | 0.70 | 7 |
| Bus load at 50 frames/s, measured (%) | 50 x frame time on a full bus; not checked on an analyser | 0.74 | 0.74 | 7 |
| Highest secured frame rate without loss (frames/s) | Freshness counters; the bus is full | 6765 | 6781 | 7 |
| Secured frame rate without loss, a rekey every 0.5 s, v1 (frames/s) | Freshness counters, steps of 500 | 2000 | not measured | 7 |
| Secured frame rate without loss, a rekey every 0.5 s, v2 (frames/s) | The same | 2500 | not measured | 8b |
| Attack frames rejected, four attacks of 60 s, PROTECTED (%) | Telemetry counters, 2260 of 2260 | 100 | – | 6 |
| Normal frames rejected during the attacks (%) | Freshness counters, 0 of 12100 | 0 | – | 6 |
| Verify a received SPEED_CMD, median / max (µs) | DWT cycles / core clock | 6.63 / 16.75 | – | 6 |
| Fail-safe after the last valid frame, max of 10 interruptions (ms) | DWT microseconds, node cut off by `CUT` | 200.0 | – | 7 |
| Fail-safe while node B computes a handshake, v1 and v2 alike, min / max of 100 (ms) | DWT microseconds, frames stopped by `HOLD` | 200.000 / 200.002 | – | 7, 8b |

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

## Phase 8 hybrid handshake (protocol v2), first version

The X25519 figures and the crypto timing still hold. Handshake times and rates are replaced by Phase 8b below.

2026-12-26. Logs in `captures/` (not in git): `crypto_20261226_195445.txt`, `handshake_20261226_201331.txt`,
`measure_20261226_203535.txt`, `isotp_20261226_203816.txt`. Comparison with v1 and test results: `phase8.md`.

| One board, 100 runs (cycles at 144 MHz) | Median | Min | Max |
| --- | ---: | ---: | ---: |
| X25519 key pair, 32 random bytes from the TRNG included | 1583403 | 1583269 | 1583778 |
| X25519 shared secret | 1484742 | 1484729 | 1484862 |
| ... without interrupts, 100 different private keys | – | 1484180 | 1484180 |
| ... without interrupts, 100 different public keys | – | 1484162 | 1484162 |
| SHA-256 of 2291 bytes, the size of a transcript | 11780 | 11750 | 12082 |
| HKDF, 128 bytes of input keying material | 5876 | 5874 | 6119 |

Peak stack of X25519: 888 bytes.

| 100 handshakes with `REKEY`, frames at 50/s on the bus (ms) | Median | Min | Max |
| --- | ---: | ---: | ---: |
| Node A, X25519, 3 operations | 31.621 | 31.620 | 31.622 |
| Node A, encapsulate | 10.956 | 10.956 | 10.957 |
| Node A, decapsulate | 11.828 | 11.827 | 11.828 |
| Node B, X25519, 3 operations | 31.626 | 31.625 | 31.627 |
| Node B, encapsulate | 10.473 | 10.471 | 10.479 |
| Node B, decapsulate | 12.317 | 12.316 | 12.317 |
| Transcript hash and HKDF, each node | 0.116 | 0.116 | 0.117 |
| Send HELLO, 49 bytes | 0.510 | 0.504 | 0.517 |
| Send CT_A, 1153 bytes | 6.822 | 6.685 | 6.872 |
| Send CT_B, 1089 bytes | 6.497 | 6.480 | 6.524 |
| Send CONFIRM_A / CONFIRM_B | 0.141 / 0.182 | 0.136 / 0.176 | 0.143 / 0.190 |
| REKEY to CONFIRMED, node A | 124.552 | 124.386 | 124.671 |
| HELLO received to CONFIRM_B sent, node B | 112.453 | 112.293 | 112.573 |

| At 50 frames/s with this firmware | Hardware CMAC | Software CMAC |
| --- | ---: | ---: |
| Sign, median / max (µs) | 5.49 / 5.49 | 13.42 / 13.62 |
| Verify, median / max (µs) | 6.85 / 8.08 | 15.51 / 18.53 |
| CPU load, node A / node B, mean (%) | 0.20 / 0.61 | 0.24 / 0.67 |
| Full bus (frames/s) | 6764 | 6781 |

- The software CMAC is slower than in Phase 7 although its code is the same. The cause was not examined.
- With a rekey every 0.5 s: no loss at 500 frames/s asked, 6 frames lost at 1000.
- ISO-TP, 1153 bytes alone on the bus, median / max: 6.695 / 6.725 ms A to B, 6.659 / 6.686 ms B to A.

## Phase 8b: X25519 work done ahead, and a receive ring

2026-12-26, final firmware. Logs: `handshake_20261226_212223.txt`, `measure_20261226_211946.txt`,
`attack_20261226_212253.txt`, `rekey_20261226_213810.txt`.

| 100 handshakes with `REKEY`, frames at 50/s on the bus (ms) | Median | Min | Max |
| --- | ---: | ---: | ---: |
| Node A, X25519 (ss_e; the key pair was ready in all 100) | 10.316 | 10.316 | 10.483 |
| Node A, encapsulate | 10.956 | 10.955 | 10.957 |
| Node A, decapsulate | 11.828 | 11.828 | 11.828 |
| Node B, X25519 (ss_e; the key pair was ready in all 100) | 10.321 | 10.316 | 10.321 |
| Node B, encapsulate | 10.473 | 10.472 | 10.479 |
| Node B, decapsulate | 12.317 | 12.317 | 12.367 |
| All five messages | 14.184 | 13.864 | 14.225 |
| REKEY to CONFIRMED, node A | 82.107 | 81.779 | 82.291 |
| HELLO received to CONFIRM_B sent, node B | 81.005 | 80.676 | 81.184 |

Frames lost with a rekey every 0.5 s, by the rate asked for:

| Node B | 1000/s | 1500/s | 2000/s | 2500/s | 3000/s |
| --- | ---: | ---: | ---: | ---: | ---: |
| Work done ahead, no ring (8 s each) | 0 | 31 | 195 | 368 | 560 |
| With the ring of 64 frames (8 s each) | 0 | 0 | 0 | 0 | 48 |
| With the ring, `measure.py` (3 s each) | 0 | 0 | 0 | 0 | 18 |

- 2500/s was then confirmed for 20 s: 0 lost. Received on average: 2214/s, because node A does not send while it computes.
- All losses were overflows of node B's receive queue, none in the CAN controller.
- 100 restarts of node B: 475 frames `NO_SESSION`, 0 `BAD_TAG`, 0 lost.

| At 50 frames/s with this firmware | Hardware CMAC | Software CMAC |
| --- | ---: | ---: |
| Sign, median / max (µs) | 5.42 / 5.42 | 13.60 / 13.75 |
| Verify, median / max (µs) | 6.83 / 8.08 | 15.04 / 17.38 |
| CPU load, node A / node B, mean (%) | 0.18 / 0.61 | 0.23 / 0.67 |
| Full bus (frames/s) | 6765 | 6781 |

## Phase 9: LMS-signed key rotation

2026-12-26. Logs: `crypto_20261226_224613.txt`, `isotp_20261226_224648.txt`, `rotate_20261226_224358.txt`,
`measure_20261226_224729.txt`, `handshake_20261226_225006.txt`, `attack_20261226_225037.txt`, `rotate_20261226_231203.txt`,
`rotate_20261226_233310.txt`. More in `phase9.md`.

| One board (cycles at 144 MHz) | Runs | Median | Min | Max |
| --- | ---: | ---: | ---: | ---: |
| ML-KEM-768 key pair, 64 random bytes from the TRNG included | 100 | 1448149 | 1447529 | 1587844 |
| LMS check, HASH registers directly | 30 | 3232162 | 2700777 | 3409335 |
| LMS check, HASH block through HAL2 | 30 | 8353997 | 6970211 | 8815096 |
| LMS check, software SHA-256 | 30 | 24039810 | 20082527 | 25358769 |

- LMS: 10 runs with each of 3 signatures, over 1241 bytes, the size of what a certificate signs. The time depends on the
  message, because each signature needs another number of hashes. Copying the signature (1456 bytes) is included.
- Peak stack: ML-KEM key pair 14792 bytes, LMS check 448 bytes.

| 22 key rotations at 50 frames/s (ms) | Median | Max |
| --- | ---: | ---: |
| Whole rotation, clock of the PC (steps of about 15 ms) | 344 | 360 |
| ROTATE to SETTLED, node A / node B | 334.6 / 327.3 | 344.3 / 341.5 |
| New static keys, node A / node B | 21.11 / 21.11 | 21.11 / 21.60 |
| Certificate check, node A / node B | 21.80 / 21.93 | 26.10 / 26.14 |
| New key set written and marked, node A / node B | 18.64 / 18.77 | 18.72 / 18.81 |

| Longest pass of the main loop (ms) | Node A | Node B |
| --- | ---: | ---: |
| Certificate check only | 1.40 | 1.58 |
| Rotation of B | 32.82 | 21.62 |
| Rotation of A | 32.82 | 21.77 |
| 100 handshakes without rotation | 32.93 | 21.68 |

- Frames lost: 0 in the 22 rotations, 0 in 6 more with 2000 frames/s asked for, 0 in 6 more with 2500.
- Fail-safe when it falls into a rotation, 20 times: 200.000 to 200.001 ms after the last valid frame.
- Peak stack: 23376 bytes on both nodes.

| Again with this firmware | Result |
| --- | ---: |
| REKEY to CONFIRMED, node A, median / max of 100 (ms) | 81.17 / 81.31 |
| Start of the program to CONFIRMED on node A, 20 resets (ms) | 106 |
| Sign, hardware / software, median (µs) | 5.45 / 13.47 |
| Verify, hardware / software, median (µs) | 7.31 / 15.27 |
| CPU load at 50 frames/s, node A / node B, hardware CMAC, mean (%) | 0.23 / 0.67 |
| Full bus, hardware / software CMAC (frames/s) | 6764.5 / 6780.4 |
| Highest tested rate without loss, a rekey every 0.5 s (frames/s) | 2500 |
| Attack frames rejected, PROTECTED, four attacks of 60 s | 2259 of 2259 |
| Legitimate frames lost during the attacks | 0 of 15123 |
| Fail-safe while node B computes a handshake, max of 100 (ms) | 200.002 |
| Restarts of node B in a rotation, back with valid keys and a session | 50 of 50 at any time, 20 of 20 while writing the key set |

## Phase 10: LMS-signed firmware updates

2026-12-27, final firmware. Logs: `update_updates_20261227_113910.txt`, `update_activation_20261227_114207.txt`,
`update_attacks_20261227_105524.txt`, `update_rollback_20261227_105555.txt`, `update_download_20261227_110225.txt`,
`measure_20261227_110721.txt`, `handshake_20261227_111000.txt`, `attack_20261227_111036.txt`, `rekey_20261227_112556.txt`,
`rotate_20261227_115330.txt`, `isotp_20261227_105014.txt`, `crypto_20261227_105103.txt`. More in `phase10.md`.

| 11 updates of each node at 50 frames/s (ms) | Node B, median | Max | Node A, median | Max |
| --- | ---: | ---: | ---: | ---: |
| Request: signature check and erasing | 100.51 | 104.37 | 94.69 | 97.89 |
| Data | 2552.47 | 2570.17 | 2032.83 | 2045.31 |
| Check of the whole image | 8.59 | 9.60 | 11.07 | 11.61 |
| Whole download | 2661.23 | 2679.96 | 2138.86 | 2150.44 |
| Activation to confirmed session | 256.70 | 263.09 | 274.29 | 282.89 |
| ... of it in the bootloader, two starts | 59.35 | 64.96 | 60.56 | 68.97 |

| Longest pass of the main loop (ms) | Node A | Node B |
| --- | ---: | ---: |
| Download for B | 1.65 | 5.81 |
| Download for A | 6.43 | 0.46 |

- Fail-safe during a download, 14 times: 200.000 to 200.002 ms after the last valid frame.
- Restarts: 30 in a download and 20 in an activation, always a valid image and a session afterwards.
- An image that never confirms was replaced after 40.3 s (node B) and 39.7 s (node A).
- Flash read-error handler: 0 calls in all tests.

| One board (cycles at 144 MHz) | Runs | Median | Min | Max |
| --- | ---: | ---: | ---: | ---: |
| LMS check H15, HASH registers directly | 30 | 3061853 | 3061642 | 3239008 |
| LMS check H15, HASH block through HAL2 | 30 | 7905882 | 7905439 | 8367212 |
| LMS check H15, software SHA-256 | 30 | 22771673 | 22771474 | 24090451 |

| RAM, 131072 bytes in all | Node A | Node B |
| --- | ---: | ---: |
| Static data (with the 64 bytes from the bootloader) and reserved stack | 79064 | 77952 |
| Free | 52008 | 53120 |
| Peak stack, of 40960 reserved | 23464 | 23504 |

| Again with this firmware | Result |
| --- | ---: |
| REKEY to CONFIRMED, node A, median / max of 100 (ms) | 81.23 / 82.22 |
| Start of the program to CONFIRMED on node A, 20 resets, without the bootloader (ms) | 112 |
| Sign, hardware / software, median (µs) | 5.47 / 12.88 |
| Verify, hardware / software, median (µs) | 7.00 / 15.57 |
| CPU load at 50 frames/s, node A / node B, hardware CMAC, mean (%) | 0.32 / 0.65 |
| Full bus, hardware / software CMAC (frames/s) | 6759.4 / 6775.1 |
| Highest tested rate without loss, a rekey every 0.5 s (frames/s) | 2500 |
| ISO-TP, 2838 bytes, A to B / B to A, median (ms) | 16.18 / 16.09 |
| Attack frames rejected, PROTECTED, four attacks of 60 s | 2260 of 2260 |
| Legitimate frames lost during the attacks | 0 of 15123 |
| Fail-safe while node B computes a handshake, max of 100 (ms) | 200.002 |
| Restarts of node B, no legitimate frame refused as bad or lost | 100 of 100 |
| Key rotation, median / max of 22 (ms) | 344 / 360 |
| Restarts of node B in a rotation, back with valid keys and a session | 50 of 50 at any time, 20 of 20 while writing the key set |

## Phase 11: Faster Keccak with XKCP

2026-12-27. Portable C and XKCP's Keccak on the same boards. The logs are listed in `phase11.md`.

| Node B, 100 runs, a new key each | Portable, median | Max | XKCP, median | Max |
| --- | ---: | ---: | ---: | ---: |
| ML-KEM-768 key generation (ms) | 10.06 | 10.55 | 7.59 | 8.27 |
| ML-KEM-768 encapsulate (ms) | 10.45 | 10.94 | 7.71 | 8.05 |
| ML-KEM-768 decapsulate (ms) | 11.80 | 12.28 | 8.75 | 9.09 |
| Peak stack, key generation / encapsulate / decapsulate (bytes) | 14784 / 17960 / 22752 | – | 14920 / 17896 / 22648 | – |

| Whole firmware | Portable | XKCP |
| --- | ---: | ---: |
| REKEY to CONFIRMED, node A, median / max of 100 (ms) | 81.21 / 82.15 | 69.39 / 70.24 |
| Start of the program to CONFIRMED on node A, 20 resets, without the bootloader (ms) | 111 | 99 |
| Longest pass of the main loop, node A / node B (ms) | 33.90 / 22.48 | 27.94 / 19.76 |
| Highest tested rate without loss, a rekey every 0.5 s (frames/s) | 2750 | 3250 |
| Highest tested rate without loss, no rekey (frames/s) | 6500 | 6500 |
| Peak stack, node A / node B (bytes) | 23464 / 23464 | 23360 / 23360 |
| Flash, node A / node B (bytes) | 73940 / 75519 | 82612 / 84191 |
| ... of it ML-KEM | 10818 | 19490 |
| Static RAM, node A / node B (bytes) | 37482 / 36373 | 37482 / 36373 |

| Again with the XKCP build | Result |
| --- | ---: |
| Sign, hardware / software, median (µs) | 5.74 / 13.81 |
| Verify, hardware / software, median (µs) | 7.18 / 15.56 |
| CPU load at 50 frames/s, node A / node B, hardware CMAC, mean (%) | 0.29 / 0.71 |
| Full bus, hardware / software CMAC (frames/s) | 6762.0 / 6777.7 |
| Attack frames rejected, PROTECTED, four attacks of 60 s | 2260 of 2260 |
| Fail-safe while node B computes a handshake, max of 100 (ms) | 200.002 |
| Restarts of node B, no legitimate frame refused as bad or lost | 100 of 100 |
| Key rotation, median / max of 3 (ms) | 344 / 344 |
| Whole download, 2 updates each, node B / node A, median (ms) | 2983.86 / 2389.29 |
| Activation to confirmed session, node B / node A, median (ms) | 251.67 / 257.79 |
| Random ML-KEM runs on node B, XKCP against portable | 0 of 5000 differ |
| ACVP and Wycheproof cases for ML-KEM-768, both builds, on each board | 656 of 656 |

| More figures from the logs of the XKCP build, used in `README.md` | Log | Result |
| --- | --- | ---: |
| CPU load at 50 frames/s, node A / node B, software CMAC, mean (%) | `measure_20261227_150107` | 0.34 / 0.76 |
| Handshake, both nodes together: X25519 / ML-KEM / five messages / HKDF and hash (ms) | `handshake_20261227_150358` | 20.6 / 33.0 / 14.0 / 0.24 |
| Node B restarted alone, 3 times: secured again after (ms) | `attack_20261227_150433` | 112 |
| Attack frames acted on, UNPROTECTED | `attack_20261227_150433` | 2260 of 2260 |
| ... SPOOF and TAMPER frames that switched the brake light on, UNPROTECTED | `attack_20261227_150433` | 1200 of 1200 |
| Legitimate frames lost, PROTECTED / UNPROTECTED | `attack_20261227_150433` | 0 of 15125 / 0 of 15126 |
| Replayed handshakes refused, PROTECTED / UNPROTECTED | `attack_20261227_150433` | 46 of 46 / 46 of 46 |
| Fail-safe trials in which node B was computing | `attack_20261227_150433` | 20 of 100 |
| New static keys on the chip, both kinds, median (ms) | `rotate_20261227_153319` | 18.64 |
| SHA-256 of a whole image, 82720 bytes, median (ms) | `update_updates_20261227_152759` | 3.10 |
| Checks passed by `crypto_test.py` on node A | `crypto_A_20261227_145405` | 4120 |
| Security code, node A / node B, flash (bytes) | Linker map | 55431 / 55698 |
| Security code, node A / node B, static RAM (bytes) | Linker map | 28027 / 28379 |
