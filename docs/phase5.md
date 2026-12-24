# Phase 5: handshake

Date: 2026-12-24. Two boards. Exit check (100 handshakes in a row confirm): **passed**, all at the
first try.

Times and stack are in `measurements.md`.

## Provisioning

`tools/provision.py` makes the keys and writes them to the boards:

1. `tools/keygen` makes one ML-KEM-768 key pair per node with the pinned mlkem-native, built in WSL.
   Random numbers come from Linux (`getrandom`). Each pair is tried out before it is written to `keys/`.
2. Each board receives its own decapsulation key and the peer's encapsulation key with `PROV` commands,
   64 bytes per line. The board compares a SHA-256 of all 3584 bytes, then writes the flash page.

- **Key page:** `0x0807C000`, 8 KB, with a SHA-256 checksum and the node's name. Our linker script ends
  the program below it, so flashing a program keeps the keys. The very last page is left alone: it holds
  a part of ST's factory demo.
- **No key bytes come back:** `PROV` answers only with a state and a byte count. Received bytes are
  cleared after success, any error, or 5 s of silence.
- **RDP is off,** so anyone with a debug probe can read the keys. These are test keys; make new ones
  before readout protection is turned on.
- `keys/` is in `.gitignore`. It holds the private keys in plain form.

## Handshake

| # | Message | Content | Bytes |
| --- | --- | --- | ---: |
| 1 | HELLO, A to B | type 1, nonce_A | 33 |
| 2 | CT_A, B to A | type 2, ct_A, nonce_B | 1121 |
| 3 | CT_B, A to B | type 3, ct_B | 1089 |
| 4 | CONFIRM_A, A to B | type 4, tag | 9 |
| 5 | CONFIRM_B, B to A | type 5, tag | 9 |

The spec left these details open; they are now fixed as follows:

| Detail | Choice |
| --- | --- |
| Transcript | Messages 1, 2 and 3 as sent, type bytes included |
| Role in the confirmation | One byte, `A` or `B` in ASCII |
| Confirmation tag | Leftmost 8 bytes of the CMAC |
| Order | B sends CONFIRM_B only after CONFIRM_A was right. So if A has a session, B has the same one |
| Time limit | 1 s per attempt. Node A starts the next attempt 1 s after the last one began |
| Rekey, node A | Drops its session as soon as it starts |
| Rekey, node B | Keeps its session until the new one is confirmed. Otherwise a recorded HELLO could end it |

- Shared secrets, the HKDF output and the unconfirmed key are cleared after use, and whenever an attempt
  ends. HKDF clears its own intermediate key.
- If the TRNG, the hash or AES hardware, or a static key fails, the attempt ends with that reason and
  the next one follows a second later.

## Commands

| Command | Effect |
| --- | --- |
| `REKEY` | New handshake. Node A only; node B answers `NOT_INITIATOR` |
| `STATS` | Session, peak stack, error counters |
| `PROV ...` | See `lib/nvm/prov.h` |

`securecan_a.elf` and `securecan_b.elf` are now the real application. The Phase 2 link test moved to
`link_a.elf` and `link_b.elf`. LD1 blinks fast without a session and slowly with one.

## Host tests

14 of 14 pass, normal and sanitizer. `tests/handshake` runs both nodes with real ML-KEM over a simulated
bus:

| Case | Result |
| --- | --- |
| Normal run, rekey | Same key on both nodes, a new key each time |
| Both tags, recomputed from the spec with `kdf` and the software CMAC | Match |
| Wrong peer key, or wrong own key, on either node | No confirmation |
| One bit changed in each ciphertext (start, middle, end), nonce or tag | Attempt fails, next one confirms |
| HELLO, CT_B and CONFIRM_A replayed from an earlier session | New key, no confirmation, running session untouched |
| Every single data frame lost in turn | Next attempt confirms |
| Each of the four TRNG calls fails; TRNG broken for 5 s | Clean end, no session, then confirms |
| Hash or AES hardware fails, damaged key | Clean end |
| Node B late, node A restarted at any point | Confirms |

`tests/nvm` and `tests/cli` cover the key page, every refused `PROV` input and the command line. As a
check of the tests themselves, 16 faults were put into copies of `handshake.c`; all 16 are caught. One
was missed at first (a shared secret not cleared), so a test was added for it.

## Board test

| Part | Result |
| --- | --- |
| 100 handshakes with `REKEY` | 100 confirmed at the first try, 41 frames each, all error counters 0 |
| 20 resets of node A, node B running | 20 confirmed at the first try |
| Node B missing at first | Node A tries every 1.00 s; confirmed soon after node B started |

Matching keys are shown only by the confirmation. No key bytes were found in the logs or in any file that
git would pick up. Wrong keys, changed messages, replays and TRNG faults were tested on the host only.

To repeat it (about 30 seconds after provisioning):

```powershell
python tools/provision.py --port-a COM15 --port-b COM16
python tools/handshake_test.py --sn-a <SN> --port-a COM15 --sn-b <SN> --port-b COM16
```

## Open point: node B restarts alone

Node A cannot notice that node B has restarted, because the protocol has no message for it. Node B then
stays in fail-safe until node A is restarted or gets a `REKEY`. The spec says that node B "retries every
second" and that restarting *either* node gives a new handshake, so something is missing.

Proposal for Phase 6: without a session, node B sends a one-byte message (type 6, REQUEST) on 0x701
every second, and node A answers with a HELLO. The message is not authenticated. A forged one could make
node A rekey, which costs availability but no secrecy; bus flooding is already out of scope.
