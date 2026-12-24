# Phase 4: ISO-TP over CAN FD

Date: 2026-12-24. Two boards. Exit check (1000 transfers of 1121 bytes each way without error):
**passed**.

Transfer times are in `measurements.md`.

## Identifiers

Node A sends all its ISO-TP frames, data and flow control, on 0x700; node B sends all of its own on
0x701 (ISO 15765-2 normal addressing). The earlier plan had both nodes send flow control on 0x702. Two
nodes sending different data on one identifier at the same moment cause a bus error, so that identifier
is gone. Each node has one receive filter, for the other node's identifier.

## `lib/isotp`

- Messages of 1 to 1121 bytes. One can be sent and one received at the same time. Static buffers only.
- A 1121-byte message is 18 data frames: 62 bytes, then 16 times 63, then 51.
- Runs in the main loop: `isotp_handle_frame()` for each received frame, `isotp_poll()` for the rest.
- It hands the CAN controller one frame at a time and waits until it has left. `can_link_tx_idle()`,
  new in this phase, tells it so.

| Setting | Value |
| --- | --- |
| N_As, N_Bs, N_Cr | 1 s each |
| Block size, STmin | Set by the receiver. 0 and 0 for normal use |
| Padding | 0xCC |

Block size 0 is safe here: a whole message is 18 frames and `can_link` queues 32, so nothing is lost
even if the main loop is busy with an ML-KEM operation (about 12 ms).

| Situation | What happens |
| --- | --- |
| Wrong sequence number or length | The receiver gives up the message at once |
| Missing frame | Noticed by the next sequence number, or after N_Cr if it was the last frame |
| No flow control | The sender gives up after N_Bs |
| A frame cannot leave | Given up after N_As |
| Message too long | The receiver refuses with flow control "overflow" |
| Previous message not taken yet | The receiver asks the sender to wait, up to 10 times, every 200 ms |
| New message before the old one is complete | The old one is dropped, the new one received |

After any of these the link works again without a reset. `isotp_abort_send()` and `isotp_reset()` give
up on request.

**For Phase 5:** as in the standard, "sent" means that all frames have left, not that the other node has
the whole message. The handshake has to rely on the answer it gets, with its own timeout and retry.

## Host tests

`tests/isotp/test_isotp.c` connects two nodes over a simulated bus. 11 of 11 host tests pass, normal
and sanitizer.

- Every length from 1 to 1121 bytes; frame bytes as in the standard; block size and gap times.
- Both directions at once, with block sizes 0 to 5.
- Each of the 18 frames lost in turn; frames swapped, repeated and shortened.
- Flow control lost, invalid, "wait" (also longer than N_Bs, and too often) and "overflow".
- A node that cannot send, before and during a transfer.
- Malformed and foreign frames; abort and reset.
- After each failure, a full transfer in both directions must work.

To check the tests themselves, 14 faults were put into a copy of the module, one at a time. All 14 were
caught.

## Board test

| Phase | Messages | Received intact | Errors | Frames per message |
| --- | ---: | ---: | ---: | ---: |
| 1: A to B | 1000 | 1000 | 0 | 19 |
| 2: B to A | 1000 | 1000 | 0 | 19 |
| 3: both at once, block size 4, STmin 200 µs | 200 each way | 200 each way | 0 | 23 |

- The receiver compares every byte. The content differs per message, position and direction.
- CAN bus errors, bus-off, overruns: 0 on both boards.
- Lost frames and timeouts were tested on the host only, not on the boards.

An earlier run also passed but showed a maximum of 19.8 ms from B to A. The cause was the test program:
node A was sorting its timing samples when the first message arrived. It now sorts after the last
transfer, and the maximum is 6.50 ms.

To repeat it (about 40 seconds):

```powershell
python tools/isotp_test.py --sn-a <SN> --port-a COM15 --sn-b <SN> --port-b COM16
```
