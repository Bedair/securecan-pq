# Phase 7: dashboard and measurements

Date: 2026-12-25. Two boards. The dashboard runs against both boards, and every cell that can be measured
without a logic analyser is filled. Pedal and unplugging are
**bench-verified**. **Still to be done by hand:** CAN cable and node B's button (see the end).

## Fail-safe in a timer interrupt

This closes the known limit of Phase 6.

- **Timer TIM2 on node B** starts again with every valid frame. After 200 ms its interrupt sets speed 0 and
  the brake, and it blinks LD1 itself. The main loop is not needed for any of it.
- **The 200 ms count from the arrival of the frame,** stamped in the CAN interrupt, not from its
  verification.
- **Only a valid frame ends it.** If the timer cannot start, the output stays safe.
- **Test:** the frames stop at a random moment while node B computes ML-KEM, 100 times.

| | Safe output after the last valid frame |
| --- | ---: |
| Shortest | 200.000 ms |
| **Worst case** | **200.002 ms** |
| When the main loop noticed, worst case (about what Phase 6 would have given) | 212.4 ms |

## Dashboard

```powershell
pip install -r dashboard/requirements.txt
python dashboard/server.py --port-a COM15 --port-b COM16
```

Then open <http://127.0.0.1:8000>. Close other programs that use the two COM ports first.

- **Shows:** mode badges, brake pedal and brake light, counters, commanded and applied speed, time to verify
  with histogram, frame log, handshake steps, bus and CPU load. Light and dark follow the system.
- **Sends:** `MODE`, `CRYPTO`, `REKEY`, `RESET_STATS`. The server refuses every other command, so `PROV`
  cannot be sent from the page.
- **Local only:** the server listens on 127.0.0.1 and accepts only its own page, so another web site open in
  the browser cannot control the boards.
- **An offline node** shows "–" for its values, and its lines stop where it was last heard. When node A is
  away, the applied speed goes on at 0, because node B still reports its fail-safe. An unplugged board
  connects again by itself.
- The handshake step times appear with the first handshake after the server has started: press REKEY.
- Uvicorn runs with `wsproto`, because its default needs a newer `websockets` than the one installed here.

## BAD_TAG after a restart of node B

On the bench node B showed one `BAD_TAG` although no attack was running.

- **Cause:** a legitimate frame. After a restart node B no longer has the old key, but node A goes on with
  the old session until CONFIRM_B. A frame sent while node B checked CONFIRM_A (about 12 ms) was read just
  after node B had changed to the new key. Make-before-break did not cover this, as there was no previous
  session to fall back on.
- **It was not new.** The logs of the Phase 6 and 7 attack tests show it too, but the test did not check for it.
- **Fix:** node A holds its next frame back from CONFIRM_A until CONFIRM_B, at most 50 ms. If CONFIRM_B is
  lost, it goes on with the old session.

`tools/rekey_test.py`, 50 frames/s, NORMAL:

| | Before the fix | After the fix |
| --- | ---: | ---: |
| Rekeys at random moments | 119 | 120 |
| Legitimate frames refused or lost | 0 | **0** |
| Restarts of node B alone | 30 | 100 |
| ... with a frame refused as `BAD_TAG` | 20 | **0** |

- About 3 frames per restart are still refused as `NO_SESSION`. Node A sends them before node B has any key,
  so node B cannot check them. The counter names them correctly.
- Logs: `captures/rekey_20261225_212223.txt` and `rekey_20261225_212651.txt` (not in git).
- In the first run node A refused one command, because bytes were left in its serial input. The dashboard
  now ends any such rest before each command.
- With this firmware each attack was repeated for 10 s: 376 of 376 frames rejected, no normal frame lost.
  The table under "Tests with the final firmware" is from before the fix, except the host tests.

## Telemetry and commands

New line every 250 ms: `sys` with session state and number, time since the last rekey, CMAC engine, bus load
and CPU load. No line carries key material.

| Command | Effect |
| --- | --- |
| `CRYPTO HW` / `CRYPTO SW` | CMAC in the AES block or in software. Both give the same tags, so the nodes may differ |
| `RESET_STATS` | Counters back to 0 |
| `RATE <n>` | Node A, for tests: frames per second, 0 = as fast as the bus takes them |
| `HOLD <ms>` | Node A, for tests: no SPEED_CMD for this time |

## Results

All figures are in `measurements.md`. The main ones:

| | Hardware CMAC | Software CMAC |
| --- | ---: | ---: |
| Sign / verify at 50 frames/s, median | 5.46 / 7.03 µs | 12.15 / 14.27 µs |
| CPU load at 50 frames/s, node A / B | 0.20 / 0.60 % | 0.23 / 0.65 % |
| Highest rate without loss | 6765 frames/s | 6781 frames/s |

- The highest rate is a full bus, so hardware or software makes no difference to it. With a rekey every
  0.5 s it is 2000 frames/s.
- Bus load at 50 frames/s: 0.70 % calculated, 0.74 % from the frame time on a full bus.
- Security code: 23.3 KB flash (9.7 KB of it ML-KEM) and 9.3 KB static RAM on node B, plus the stack.
- **Needs a logic analyser:** pedal read to brake light, and power-up to CONFIRMED.

## Tests with the final firmware

| Test | Result |
| --- | --- |
| Host tests, normal and sanitizer | 15 of 15 each |
| `link_test.py`, 60 s; `isotp_test.py`, 1000 messages each way | Passed |
| `handshake_test.py` | 100 of 100 confirmed |
| `attack_test.py`, all parts | Passed: 2260 of 2260 attack frames rejected when PROTECTED, no normal frame lost |
| `measure.py` | Passed |
| `dashboard_test.py --seconds 600` | Every button works; 29999 frames in 10 minutes, no gap, no reject, no fail-safe |

To repeat it:

```powershell
python tools/attack_test.py --sn-a <SN> --port-a COM15 --sn-b <SN> --port-b COM16
python tools/measure.py --sn-a <SN> --port-a COM15 --sn-b <SN> --port-b COM16
python tools/dashboard_test.py --seconds 600
python tools/size_report.py
# with the dashboard running:
python tools/rekey_test.py --sn-a <SN> --sn-b <SN>
```

`attack_test.py --only busy` runs the fail-safe test alone. `dashboard_test.py` also needs the `websockets`
package.

## Bench-verified by the owner

2026-12-25, from the dashboard, before the BAD_TAG fix:

- The brake light on node B follows the pedal.
- Node B unplugged and plugged in again: secured again through REQUEST, session 2, 1 try.
- Node A unplugged: node B in fail-safe after 200.0 ms.

## Still to do by hand

No result is recorded for these yet:

1. `attack_test.py` with `--cable`.
2. Node B's button toggles PROTECTED / UNPROTECTED; the badge on the dashboard follows.

## Known limits

- Above 2000 frames/s, frames can be lost during a rekey, because node B's queue holds 32. At the 50 frames/s
  of this project there is a wide margin.
- The CPU load leaves out what the main loop also does when it is quiet; see `measurements.md`.
