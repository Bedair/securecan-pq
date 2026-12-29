# Phase 9: LMS-signed key rotation

Date: 2026-12-26. Two boards. All host and board tests **passed**. All figures come from the boards unless a line says otherwise.

A node replaces its static ML-KEM-768 and X25519 keys while the link runs. **The new private keys are made on the chip
and never leave it.** The new public keys count only with a certificate signed with LMS (RFC 8554), a hash-based
signature that a quantum computer does not break.

## Flow

```
 PC (signer)                Node A                               Node B
 ROTATE B, version  --UART--> ROTATE ----------- CAN ----------> new key pairs from the TRNG, pending in RAM
                    <--UART-- <----------------- CAN ----------- KEYS: ek', S' (public only)
 marks the index as used,
 then signs
 CERT               --UART--> CERT ------------- CAN ---------->
                              checks it in slices                checks it in slices
                              <----------------- CAN ----------- RESULT
                              USE (which set), then a normal handshake with the new keys
                              CONFIRM ok: writes the free slot   CONFIRM ok: writes the free slot
                              SETTLED <--------- CAN ----------> SETTLED
                              erases the old slot                erases the old slot
```

For node A's own keys it is the same, but A makes the keys, and ROTATE only announces the rotation to B.

| Message | Type, ID | Bytes | Protected by |
| --- | --- | ---: | --- |
| USE: versions of the set for the next handshake | 7, 0x700 | 9 | Nothing; the handshake itself decides |
| ROTATE: node, new version | 8, 0x700 | 14 | CMAC with the session key |
| KEYS: node, version, ek', S' | 9, 0x701 | 1230 | CMAC with the session key |
| CERT: the certificate | 10, 0x700 | 2678 | LMS signature |
| RESULT: node, version, verdict of node B | 11, 0x701 | 15 | CMAC with the session key |
| SETTLED: versions stored, "I still hold two sets" | 12, both | 18 | CMAC with the session key |

- **Why the CMACs:** without the one on KEYS, an attacker on the bus could swap the public keys before the PC signs them.
  The MAC input begins with `"SecureCAN-PQ rot"` and the sender, so no tag can be used for another purpose or sent back.
- **Certificate** (2677 bytes): node ID (1), key version (4), ek' (1184), S' (32), HSS signature (1456). Signed:
  `"SecureCAN-PQ cert v1"` and everything before the signature.
- **Checks, in this order:** length, node ID, version higher than the stored one, signature, belongs to the running
  rotation. The node whose keys change also compares them with its own pending ones, and node A with those it received.
  Each rejection is counted by reason.
- **On any failure** both nodes keep the old keys and wipe the pending ones: a rejected certificate, a missing answer,
  three failed handshakes, or another handshake in between.
- **After the commit** ss_s belongs to the new keys, and the old private keys are gone from RAM and flash. The host tests
  search both for them.

## Trust anchor and parameters

HSS public key with one level, 60 bytes, `LMS_SHA256_M32_H10` with `LMOTS_SHA256_N32_W8`.

| | W4 | **W8** |
| --- | ---: | ---: |
| Signature with H10 (bytes) | 2512 | **1456** |
| CAN FD data frames for the certificate | 60 | **43** |
| Hashes for one check, calculated average | about 515 | about 4450 |

- **W8 was chosen:** the check takes about 22 ms, runs in slices beside the normal work, and is needed only for a rotation.
  The shorter signature saves bus time and, on both nodes, RAM for good.
- **H10** gives 1024 signatures. One rotation takes one, so that is a rotation of each node every week for almost ten
  years. H15 would make the signature 160 bytes longer and key generation on the PC 32 times slower.
- **One level** is enough for one signer. A second would add a second signature and key to each certificate.
- `tools/provision.py` writes the anchor through the ST-LINK. No firmware code can write that page, and no CAN or UART
  command changes it.

## LMS on the node

`firmware/lib/lms/`, our own code, 1116 bytes of flash. It covers RFC 8554 with H5/H10 and W4/W8.

- **Why not a vendored one:** the reference implementations check a signature in one call, which would block the main
  loop for 20 ms or more. This one works in steps and has no dependencies. A verifier handles only public data, so there
  is nothing to keep secret or constant-time. It is tested with both official test cases.
- **It needs no copy of the signature:** the chain ends overwrite it in place. Peak stack: 448 bytes.
- **Slices:** 256 hashes per pass of the main loop.

| SHA-256 used for one check, 10 runs with each of 3 signatures (ms) | Median | Maximum |
| --- | ---: | ---: |
| **HASH block, registers directly** (`port_crypto_sha256_public`), in use | **22.45** | 23.68 |
| HASH block through HAL2, as for HKDF | 58.01 | 61.22 |
| Software, portable C | 166.94 | 176.10 |

- The hashes are short (55 bytes), so what HAL2 does around each one costs more than the hash itself.
- The direct version is for public data only: unlike the one for HKDF, it does not clear the block afterwards. It runs
  only in the main loop, like every other use of the block. On the board it was compared with the other two for 1665
  combinations of length and split.
- The time depends on the message: each signature needs a different number of hashes. The range over 44 real checks is in
  the results below.

## Signer on the PC

`tools/lms_signer.py`, with `pyhsslms` 2.0.1 (BSD, by the author of the LMS RFCs for CMS) vendored unmodified in
`tools/third_party/` and pinned by hash. Signing twice with the same one-time key would let an attacker forge
certificates, and the library writes its state only **after** signing. So our code handles the state:

1. The index goes into a journal, which is synced to disk.
2. Then into the state file, which is replaced as a whole and synced.
3. Only then it signs, checks its own signature with the library, and returns it.

- **It refuses to run** if either file is missing, damaged, belongs to another key, or disagrees with the other one, and
  if another program is signing.
- **After a crash** while signing, `python tools/lms_signer.py recover` gives up every index that may have been used. It
  never goes back.
- Each version is signed once for each node.

## Flash

Bank 2, pages of 8 KB. Programs run from bank 1 and are linked to end below 0x08078000 (480 KB).

| Address | Page | Content | Written by |
| --- | ---: | --- | --- |
| 0x08078000 | 28 | Trust anchor: magic `SCQA`, HSS public key (60), SHA-256 | ST-LINK only |
| 0x0807A000 | 29 | Key page, slot 1 | Firmware |
| 0x0807C000 | 30 | Key page, slot 0 | Firmware |
| 0x0807E000 | 31 | Not used; holds a part of ST's factory demo | – |

| Key page, layout version 3 | Bytes |
| --- | ---: |
| Magic `SCQK`, layout version, node, reserved | 8 |
| Version of A's keys, version of B's keys | 8 |
| Own ML-KEM key, peer's ML-KEM key, own X25519 key, peer's X25519 key | 3648 |
| SHA-256 of everything above | 32 |
| Valid mark | 16 |

- **Order:** erase the free slot, write the set in 1 KB steps, read it back and compare, then write the mark. Until the
  mark is there the slot does not count.
- **At boot** the highest valid version wins. Unfinished slots are erased.
- **Why SETTLED:** the two nodes cannot commit at the same instant. So each keeps its old set until the other has said,
  under the new session key, that it holds the new one. At every moment both hold at least one set in common. If they
  start with different ones, a failed handshake makes node A try its other set, and USE tells node B which one.
- **A write cut off by a reset** can leave 16 bytes that the flash's error correction cannot repair. Reading them raises
  an NMI, for which ST's start-up code has only an endless loop. Our handler notes the error, and the slot counts as
  damaged.
- **Pages of layouts 1 and 2 are refused** (`OLD_KEY_PAGE`). Provision both boards once.

## Results

`tools/rotate_test.py`, logs `captures/rotate_20261226_224358.txt`, `..._231203.txt` and `..._233310.txt` (not in git).

| Rotation of B, then of A, then 20 more | Median | Maximum |
| --- | ---: | ---: |
| Whole rotation, as the PC sees it (ms) | 344.00 | 360.00 |
| ... of it signing, on the PC (ms) | 15.00 | 31.00 |
| New ML-KEM-768 and X25519 key pairs, node A (ms) | 21.11 | 21.11 |
| New ML-KEM-768 and X25519 key pairs, node B (ms) | 21.11 | 21.60 |
| Certificate check, node A (ms) | 21.80 | 26.10 |
| Certificate check, node B (ms) | 21.93 | 26.14 |
| New key set written and marked, node A (ms) | 18.64 | 18.72 |
| New key set written and marked, node B (ms) | 18.77 | 18.81 |
| **Legitimate frames lost or rejected, fail-safes** | **0** | **0** |

| No disruption | Node A | Node B |
| --- | ---: | ---: |
| Longest pass of the main loop, certificate check only (ms) | 1.40 | 1.58 |
| ... whole rotation of B (ms) | 32.82 | 21.62 |
| ... whole rotation of A (ms) | 32.82 | 21.77 |
| ... handshake alone, for comparison (ms) | 32.93 | 21.68 |
| ... handshake alone in Phase 8b (ms) | 33.52 | 21.65 |
| Peak stack (bytes) | 23376 | 23376 |

- **Reception:** 6 rotations in a row with 2000 frames/s asked for, and 6 with 2500, lost no frame. That is the highest
  rate that Phase 8b reached with rekeys.
- **Fail-safe:** frames were stopped at 20 random moments in rotations, so that the 200 ms ran out in the middle of one.
  The output was safe 200.000 to 200.001 ms after the last valid frame.

| Wrong certificate, 3 of each, from the PC through node A | Node A | Node B |
| --- | --- | --- |
| Forged: new keys, with the signature of a genuine certificate | `BAD_SIGNATURE` | `BAD_SIGNATURE` |
| Replayed: one that was used before | `OLD_VERSION` | `OLD_VERSION` |
| Wrong node: genuinely signed, for a third node | `WRONG_NODE` | `WRONG_NODE` |

All were counted, none changed a key or a session, and no frame was lost. The dashboard has a button for each.

**Power-fail test:** node B restarts itself with its independent watchdog, which waits for nothing, not even a flash write.

| Restarts of node B | At any time in a rotation | While it writes the new set |
| --- | ---: | ---: |
| Restarts | 50 | 20 |
| Started with a valid key set, and got a session without help | **50** | **20** |
| Back on the old keys / rotation completed | 32 / 18 | 18 / 2 |
| Start of the program to the new session, median / max (ms) | 96 / 3079 | 1117 / 1119 |

- In the second column, 18 restarts cut off the writing, and 2 came between the valid mark and the erasing of the old set.
- The new session takes about 1 s longer if node A already uses the new set: its first try fails, then it changes sets.
- Afterwards both nodes held one set with the same versions each time, and the next rotation worked.
- Whether a cut-off write raised the NMI described above is not reported by the firmware, so it is not known.

| Size (bytes) | Phase 8b, A / B | Phase 9, A / B | Difference |
| --- | ---: | ---: | ---: |
| Flash, whole program | 55435 / 56978 | 66374 / 67913 | +10939 / +10935 |
| Flash, security code without the software CMAC | 30137 / 30352 | 38986 / 39201 | +8849 / +8849 |
| Static RAM, whole program | 18921 / 17811 | 31231 / 30121 | +12310 / +12310 |
| ... of it ISO-TP's two message buffers | 2306 | 5356 | +3050 |

- Flash went to the rotation (5194), the LMS check (1116), ML-KEM key generation (852), key storage (887), the
  handshake (444) and the hardware port (296); the rest is mostly telemetry and commands.
- RAM went to the state of the rotation, about 9.2 KB: the pending key set (3712), the certificate (2678), the public keys (1216)
  and a work buffer for tagged messages; and to ISO-TP, whose longest message grew from 1153 to 2678 bytes.

**Everything else, again with this firmware** (Phase 8b in brackets where it differs)

| Test | Result |
| --- | --- |
| Attacks, 60 s each, PROTECTED | 2259 of 2259 attack frames and 46 of 46 replayed handshakes rejected; 0 of 15123 legitimate frames lost |
| Fail-safe while node B computes a handshake, 100 times | 200.000 to 200.002 ms |
| 100 handshakes, REKEY to CONFIRMED | 81.17 ms median, 81.31 ms max, all at the first try (Phase 8b: 82.11 / 82.29) |
| Program start to CONFIRMED | 106 ms (104). The boot now checks two key slots |
| Highest tested rate without loss, a rekey every 0.5 s | 2500 frames/s (2500) |
| Rekey and restart test | 120 rekeys and 100 restarts of node B: 0 legitimate frames refused as bad or lost |
| Peak stack, both nodes | 23376 bytes (22232), of 40960 reserved |

## Tests

| Level | What | Result |
| --- | --- | --- |
| Host, LMS | RFC 8554 Appendix F, both test cases; every byte of each signature and key changed in turn; truncated and too long; leaves that do not exist; steps of 1 to 100000 hashes | Passed |
| Host, signer | 8 certificates checked by the nodes' code, one with every byte changed; missing, damaged, older state or journal; a crash at every write to the disk; two programs at once; key used up | Passed |
| Host, rotation | Both nodes over a simulated bus, with real cryptography: both directions; forged, replayed, wrong-node, truncated certificate, also in the middle of a rotation; each message lost or changed; power loss at every flash operation of either node and of both; restarts all along; flash faults; forged USE; no old private key left in RAM or flash | Passed |
| Host, key storage | Every byte of a set and of the anchor changed; stop at every write; unreadable flash; provisioning with old versions | Passed |
| Host, in total | 25 tests, normal and with the address and undefined-behaviour sanitizers | Passed |
| Fault injection | 43 deliberate faults: 31 in the rotation, key storage and handshake, 7 in the LMS check, 5 in the signer | 41 caught; for 2 a second safeguard prevents any effect |
| Board, vectors | RFC 8554 cases, changed signatures, three SHA-256 versions, key generation: 1798 new checks | Passed |
| Board, ISO-TP | 2400 messages of 2678 bytes, 1000 each way alone, then 200 each way at once | Passed |
| Board, dashboard | Every button, the new ones included; no long hex string reaches the page | Passed |

- **The wipe of ss_s from Phase 8b:** the boards never show a key, so there it is seen only indirectly: after each
  rotation the handshake confirms, which needs the new ss_s on both sides. That the old value is gone from RAM is
  checked on the host.
- **Key search:** all captures and all files that git would pick up were searched for pieces of every provisioned private key
  and of the LMS seed: none found. The keys made on the chips cannot be searched for, because nobody has them.

## Found while testing

- **Node A could start its next handshake try before the rotation had chosen the other key set.** Both nodes then
  changed sets back and forth without meeting. Now a new try waits until the result of the last one was handled.
- **Node B lost about 9 frames per rotation at 2000 frames/s.** It computed the new ss_s (12 ms) when USE arrived, and
  HELLO followed at once with 22 ms more, too long for its ring of 64 frames. Now both nodes compute it right after the
  certificate check, before node A may start the handshake.
- **X25519 had become 19 % slower**, 12.3 instead of 10.3 ms. The larger buffers had moved the upper end of the stack into
  the second RAM block (SRAM2). Our copy of the linker script now puts the stack at the start of RAM. The same step gives
  a stack overflow no data of ours to overwrite.
- **The first power-fail run stopped at restart 7** because node B got no session within 10 s. The keys were right. Node A
  answers REQUEST at most every 2 s, and the gap doubles up to 32 s when they keep coming, as decided in Phase 5. The
  test now leaves 10 quiet seconds between restarts, as after a normal power-up. **In practice:** a node B that restarts
  several times within seconds may wait up to 32 s for its session, in fail-safe.

## Limits

- **The PC and its USB link to node A are trusted.** Whoever controls that link can load a whole key page with `PROV`,
  and can offer keys to the signer. They cannot change the trust anchor that way.
- **Signatures are used up by testing.** The tests of this phase took 349 of the 1024; a full run of `rotate_test.py` takes about
  115. For a new LMS key, delete `keys/lms` and provision both boards again.
- **Flash protection is off.** Neither RDP nor write protection of the anchor page is enabled, so an ST-LINK can read the
  keys and replace the anchor.
- **The first keys come from the PC.** `keys/` still holds their private halves. After one rotation of each node they are
  no longer in use.
- **A backup of `keys/lms` put back later** cannot be noticed if both files are from the same moment. The signer would
  then use one-time keys twice. Never copy or restore that folder.
- **A forged certificate costs time:** each one with a valid header takes both nodes about 25 ms of computing, in slices beside
  the normal work.
- **USE is not authenticated.** A forged one can make one handshake fail; the session goes on.
- **A power loss between commit and SETTLED** can take both nodes back to the old keys. The rotation is then repeated.

## Try it

```powershell
# once: flash both boards, then keys and trust anchor
python tools/provision.py --port-a COM15 --sn-a <SN> --port-b COM16 --sn-b <SN>

python tools/rotate.py B            # with the dashboard closed; or use its ROTATE buttons
python tools/lms_signer.py status   # signatures left

python tools/rotate_test.py         # everything above; about 18 minutes, most of it waiting between restarts
python tools/crypto_test.py --node A --sn <SN> --port COM15    # LMS vectors and benchmark on one board
```
