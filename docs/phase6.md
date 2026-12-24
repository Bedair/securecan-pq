# Phase 6: secured link and attacks

Date: 2026-12-24. Two boards. Exit check (on-target attack tests): **passed**. Pulling the real CAN
cable and pressing the two buttons are **still to be done by hand**.

There is no potentiometer and no servo yet. Node A sends a speed ramp instead (100 to 900 ‰ and back in
8 s, never 1000 and never with the brake, so only an attack looks like one). On node B, LD1 stands in for
servo and brake LED. The real parts go behind `read_speed()` in `node_a.c` and `actuate()` in `node_b.c`.

## The secured link

- **`lib/freshness`:** counters from 0 for every session. Node A asks for a rekey 65536 frames before
  2^31 and never sends a counter from 2^31 on.
- **`lib/secoc`:** builds and checks the 16-byte frame. The tag is checked first; only then does the
  counter count. So `STALE` and `TOO_FAR` always mean a frame with a right tag.
- **A counter is used up only when the CAN controller takes the frame.** While the bus is down it stands
  still, so node B's window of 4096 still fits afterwards.
- **After the bus comes back,** up to 3 frames that waited in the controller arrive first. Their tags and
  counters are right, but their speed is as old as the interruption. The next one follows within 20 ms.

## REQUEST and make-before-break

- Without a session, node B sends REQUEST (type 6, 1 byte) at start and then every second. Node A answers
  with a handshake. This closes the open point of Phase 5.
- Node A answers at most one REQUEST per 2 s. The gap doubles on repeats, up to 32 s, and is reset after
  10 s without a REQUEST.
- Both nodes keep their session until a new one is confirmed. Node B changes over first, so it accepts the
  old session too until the first valid frame of the new one. That also covers a lost CONFIRM_B.
- **Accepted limitation:** REQUEST is not authenticated. A forged one can cause extra rekeys, not reveal
  keys or break the session. While someone keeps forging it, a restarted node B may wait up to 32 s.

## Node A: attacks

The user button goes through the modes; `MODE <name>` does the same. One attack frame every 100 ms, while
the normal frames go on every 20 ms. LD1 blinks faster during an attack.

| Mode | What is sent |
| --- | --- |
| SPOOF | Speed 1000 and brake, next counter, tag made with a random key |
| REPLAY | The valid frame that was the latest when the mode was entered |
| TAMPER | The latest valid frame, changed to speed 1000 and brake, tag and counter unchanged |
| HS_REPLAY | HELLO, CT_B, CONFIRM_A and the last 10 frames of the previous session, over and over. If there is no previous session yet, node A rekeys first |

## Node B: enforcement

- The user button, or `MODE PROTECTED` / `MODE UNPROTECTED`, switches the protection. It starts protected.
- **UNPROTECTED** acts on every 16-byte frame on 0x100, but still checks and reports it. The handshake and
  the fail-safe stay: only a valid frame ends the fail-safe, so an attacker cannot.
- **Fail-safe** (speed 0, brake on): no valid frame for 200 ms, or no session. Rejected frames do not count.
- LD1: steady = brake or fail-safe, otherwise it blinks, faster with higher speed.
- Every frame is reported with its verdict, whether it was acted on, and the time to verify it. Counters
  follow every 250 ms. The bus load field of the spec is left for Phase 7.

| Command | Effect |
| --- | --- |
| `MODE <name>` | See above |
| `CUT <ms>` | Takes the node off the bus by putting its CAN transceiver in standby, up to 120 s |
| `STATS` | As before; the answer is now of type `diag`, because `stat` is the periodic one |

## Host tests

15 of 15 pass, normal and sanitizer. New:

| Area | Cases |
| --- | --- |
| `secoc` | Frame layout against the spec with the software CMAC; each of the 128 bits changed; other CAN ID and Data ID; AES failure |
| Counter | Equal, older, last + 4096 (accepted), last + 4097 (refused), first frame of a session, rekey and stop at lowered limits, 2^31 |
| Two sessions | Changeover, no replay in between, new session never used by the sender |
| Handshake | Rekey fails at each of the five messages and node A keeps its session; REQUEST after a restart of node B; 100 s of forged REQUESTs give 7 rekeys and never a moment without a session |

As a check of the tests, 44 faults were put into copies of `handshake.c`, `secoc.c` and `freshness.c`. All
44 are caught. In the first round 3 of 46 were missed: two led to new tests, one showed a needless
variable, which was removed together with its faults.

## Board tests

`tools/attack_test.py`, 60 s per line. Rejected means refused by the check; acted on means it reached the
output.

| Attack | Node B | Attack frames | Rejected | Acted on | Normal frames accepted | Missing or repeated |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| SPOOF | PROTECTED | 599 | 599 | 0 | 3025 | 0 |
| REPLAY | PROTECTED | 600 | 600 | 0 | 3025 | 0 |
| TAMPER | PROTECTED | 599 | 599 | 0 | 3025 | 0 |
| HS_REPLAY | PROTECTED | 460 | 460 | 0 | 3026 | 0 |
| SPOOF | UNPROTECTED | 599 | 599 | 599 | 3025 | 0 |
| REPLAY | UNPROTECTED | 600 | 600 | 600 | 3026 | 0 |
| TAMPER | UNPROTECTED | 599 | 599 | 599 | 3025 | 0 |
| HS_REPLAY | UNPROTECTED | 460 | 460 | 460 | 3026 | 0 |

- REPLAY is refused as `STALE`, the others as `BAD_TAG`.
- HS_REPLAY also replayed 46 handshakes in each run. All 92 were refused, and the session went on.
- No bus errors, no fail-safe during the attacks.
- Normal frames are judged by their counters: each must be accepted once and in order.

| Interruption | Result |
| --- | --- |
| Node B restarted alone, 3 times | Secured again after 68 to 75 ms, through REQUEST |
| Node A restarted alone, 3 times | Secured again after 62 ms |
| Node A cut off the bus: 1 s, 3 times 3 s, 90 s | Fail-safe after 200.0 ms; valid frames again at most 20 ms after the end. Node A went bus-off 24985 times and recovered each time |
| Node B cut off the bus, same times | Fail-safe after 200.0 ms; valid frames again at most 7 ms after the end. No bus-off |

- "Cut off" is the `CUT` command, not a pulled cable. 90 s is longer than 4096 frame periods.
- The handshake test of Phase 5, the link test (45 s) and the ISO-TP test were repeated: all passed.

To repeat it (about 13 minutes):

```powershell
python tools/attack_test.py --sn-a <SN> --port-a COM15 --sn-b <SN> --port-b COM16
```

## Still to do by hand

1. Run the command above with `--cable` added. When it asks, pull the CAN cable, wait a few seconds and
   plug it in again. It prints the fail-safe time and the recovery.
2. Press the button on node A five times (LD1 blinks faster in the four attack modes) and the button on
   node B twice (in UNPROTECTED, LD1 flickers during an attack).

## Known limits

- Node B calculates ML-KEM in steps of up to about 12 ms, and nothing else runs meanwhile. If the link
  fails just then, the fail-safe can come that much later than 200 ms.
- A frame that is right but `TOO_FAR` can only follow after more than 4096 lost frames that node A
  believes sent. Then the link needs a `REKEY`. This did not happen in the 90 s interruptions.
- Forged and repeated REQUESTs were tested on the host only.
