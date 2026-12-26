# Phase 6: secured link and attacks

Date: 2026-12-24. Two boards. Exit check (on-target attack tests): **passed**. The pedal, and
unplugging each board, are **bench-verified**. Pulling the CAN cable and node B's button are
**still to be done by hand** (see the end).

**Demo without servo and potentiometer** (changed after the first version of this phase):

- **Node A's button is the brake pedal.** Held = brake bit set in the signed SPEED_CMD, released = cleared.
- **Node B's LD1 is the brake light.** Solid on = brake command, off = none, fast blinking (5 Hz) =
  fail-safe.
- **Attacks are selected only with `MODE`,** later from the dashboard. Until then, any serial terminal on
  node A's port does.
- The speed is a ramp for the dashboard (100 to 900 ‰ and back in 8 s). It never reaches 1000, so 1000
  always comes from an attack.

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

`MODE <name>` selects the attack, `MODE NORMAL` ends it. One attack frame every 100 ms, while the normal
frames go on every 20 ms. Node A's LD1 blinks faster during an attack.

Each attack frame goes directly behind a normal one. Its effect lasts until the next normal frame, so in
UNPROTECTED a false brake command lights the brake light for about 20 ms, ten times per second. At a
random moment the flash could be too short to see.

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
- LD1 is the brake light, see above. In fail-safe the brake counts as applied, and LD1 blinks.
- Every frame is reported with its verdict, whether it was acted on, and the time to verify it. Counters
  follow every 250 ms. Bus load came with Phase 7.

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

| Attack | Node B | Attack frames | Rejected | Acted on | False braking | Normal frames accepted | Missing or repeated |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| SPOOF | PROTECTED | 600 | 600 | 0 | 0 | 3025 | 0 |
| REPLAY | PROTECTED | 600 | 600 | 0 | 0 | 3025 | 0 |
| TAMPER | PROTECTED | 600 | 600 | 0 | 0 | 3026 | 0 |
| HS_REPLAY | PROTECTED | 460 | 460 | 0 | 0 | 3024 | 0 |
| SPOOF | UNPROTECTED | 600 | 600 | 600 | 600 | 3025 | 0 |
| REPLAY | UNPROTECTED | 600 | 600 | 600 | 0 | 3025 | 0 |
| TAMPER | UNPROTECTED | 600 | 600 | 600 | 600 | 3025 | 0 |
| HS_REPLAY | UNPROTECTED | 460 | 460 | 460 | 0 | 3025 | 0 |

- False braking: attack frames that switched the brake light on. REPLAY and HS_REPLAY repeat old frames, and
  nobody had pressed the pedal in those.
- REPLAY is refused as `STALE`, the others as `BAD_TAG`.
- HS_REPLAY also replayed 46 handshakes in each run. All 92 were refused, and the session went on.
- No bus errors, no fail-safe during the attacks.
- Normal frames are judged by their counters: each must be accepted once and in order.

| Interruption | Result |
| --- | --- |
| Node B restarted alone, 3 times | Secured again after 69 to 83 ms, through REQUEST |
| Node A restarted alone, 3 times | Secured again after 62 ms |
| Node A cut off the bus: 1 s, 3 times 3 s, 90 s | Fail-safe after 200.0 ms; valid frames again at most 12 ms after the end. Node A went bus-off 24986 times and recovered each time |
| Node B cut off the bus, same times | Fail-safe after 200.0 ms; valid frames again at most 9 ms after the end. No bus-off |

- "Cut off" is the `CUT` command, not a pulled cable. 90 s is longer than 4096 frame periods.
- LD1 on node B was read through the debug probe: off in normal operation, blinking in fail-safe, off again
  afterwards.
- The handshake test of Phase 5 was repeated with this build, the link test (45 s) and the ISO-TP test with
  the first version of this phase: all passed.

To repeat it (about 13 minutes):

```powershell
python tools/attack_test.py --sn-a <SN> --port-a COM15 --sn-b <SN> --port-b COM16
```

## Bench-verified by the owner

On the boards, 2026-12-25, read from the dashboard:

| Check | Result |
| --- | --- |
| Pedal (node A's button) | The brake light on node B follows |
| Node B unplugged and plugged in again | Secured again through REQUEST: session 2, 1 try |
| Node A unplugged | Node B in fail-safe after 200.0 ms |

This run also showed one normal frame refused as `BAD_TAG`. It was a fault, fixed since: see `phase7.md`.

## Still to do by hand

1. Run the command above with `--cable` added. When it asks, pull the CAN cable, wait a few seconds and
   plug it in again. It prints the fail-safe time and the recovery.
2. Press node B's button: the protection toggles.

## Known limits

- Fixed in Phase 7: the fail-safe could come up to about 12 ms late while node B calculated ML-KEM. It is
  now a timer interrupt, see `phase7.md`.
- A frame that is right but `TOO_FAR` can only follow after more than 4096 lost frames that node A
  believes sent. Then the link needs a `REKEY`. This did not happen in the 90 s interruptions.
- Forged and repeated REQUESTs were tested on the host only.
