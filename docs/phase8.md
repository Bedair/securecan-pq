# Phase 8: hybrid key agreement, X25519 + ML-KEM-768 (protocol v2)

Date: 2026-12-26. Two boards. All host and board tests **passed**. All figures come from the boards.

**Phase 8b** (same day) took fixed X25519 work out of the handshake and gave node B a second receive ring. The results
below are from the final firmware unless they say 8a, the first version.

The session key stays secret if **either** ML-KEM-768 **or** X25519 is broken.

## Protocol

| # | Message | Content | Bytes | CAN FD data frames |
| --- | --- | --- | ---: | ---: |
| 1 | HELLO, A to B | type 1, nonce_A (16), X_A (32) | 49 | 1 |
| 2 | CT_A, B to A | type 2, ct_A, nonce_B (32), X_B (32) | 1153 | 19 |
| 3 | CT_B, A to B | type 3, ct_B | 1089 | 18 |
| 4, 5 | CONFIRM_A, CONFIRM_B | as in v1 | 9 | 1 each |

```
K = HKDF-SHA-256(salt = nonce_A || nonce_B, IKM = ss_1 || ss_2 || ss_e || ss_s,
                 info = "SecureCAN-PQ v2" || SHA-256(HELLO || CT_A || CT_B))
```

| Secret | From | What it gives |
| --- | --- | --- |
| ss_1, ss_2 | ML-KEM-768 to each node's static key | Secrecy and authentication, also against a quantum computer |
| ss_e | X25519 of two ephemeral keys | Secrecy if ML-KEM fails, and forward secrecy |
| ss_s | X25519 of the two static keys | Authentication if ML-KEM fails |

- **nonce_A is 16 bytes, not 32 as in v1** (confirmed by the owner). With 32, HELLO would be 65 bytes and could not fit one frame. ISO-TP
  (2 bytes), type (1) and X_A (32) leave at most 29. 16 random bytes do not repeat in practice, and X_A is new
  each time as well.
- **All-zero X25519 output:** the attempt ends with `ZERO_SECRET`, for ss_e and ss_s. Node B checks X_A before it
  answers.
- **Wiping:** node B wipes x_B as soon as it has ss_e. Node A wipes x_A when CT_A arrives. All shared secrets are
  wiped right after K is derived, and whenever an attempt ends. The one exception is ss_s, see below.
- **No downgrade:** there is no v1 code left. A v1 HELLO has another length and is ignored.
- **Unchanged:** CAN IDs, REQUEST, make-before-break, the pause between CONFIRM_A and CONFIRM_B, freshness, and the
  fail-safe in the TIM2 interrupt.

## X25519 work done ahead (8b)

No message and no key changes; only the time at which the work is done.

- **ss_s** is the same in every handshake. Each node computes it once at boot, after the key page has passed its check,
  and keeps it in RAM. It is as secret as the static private key: never printed, logged or sent.
- **ss_s is wiped** when the key page is written again (also if writing fails), and when `PROV` or `REKEY` finds that the
  page fails its check. The running session goes on, but no new handshake succeeds.
- **The ephemeral pair** for the next handshake is made in idle time, after boot and after each handshake. It is used once
  and then wiped, also if that handshake fails. If none is ready, the pair is made during the handshake, as in 8a. Node A
  does so at every boot, because it starts at once.
- **Idle work** is done in the main loop, only while no handshake runs and no received frame waits. It takes 11 ms, less
  than one ML-KEM step in v1. No interrupt is masked, so reception and the fail-safe go on.

## Receive ring for SPEED_CMD (8b)

The work done ahead alone was not enough: with a rekey every 0.5 s, node B lost no frame at 1000 frames/s, but 31 in 8 s
at 1500 and 195 at 2000. So SPEED_CMD frames now have their own ring, filled from the FDCAN receive interrupt.

- **Size:** 64 frames. The longest step of 22 ms needs 44 at 2000 frames/s.
- **Cost on node B:** 1688 bytes of RAM and 388 bytes of flash. Node A does not use it.
- Handshake frames keep the old queue of 32, and frames of one kind cannot push out the other.
- The main loop still gets all frames in the order in which they arrived.

## Library: Monocypher 4.0.3

Vendored unmodified in `firmware/third_party/monocypher/`, pinned by release hash and commit (see the README there).
The wrapper is `firmware/lib/x25519/`.

| Criterion | Finding |
| --- | --- |
| Licence | BSD-2-Clause or CC0, at our choice |
| Size | One C file, no dependencies, no allocation. X25519 with the wrapper takes 5680 bytes of flash and no static RAM; the linker drops the rest |
| Stack | 888 bytes, far below ML-KEM's |
| Constant time | The authors claim no secret-dependent branches or indices. They warn that Cortex-M CPUs **may lack constant-time multiplication** |
| Checked here | On the board, without interrupts: 100 different private keys, all-zero and all-one included, take exactly 1484180 cycles each; 100 different public keys exactly 1484162 |
| Review | Audited by Cure53 in June 2020. That was before the 4.x releases |

- The cycle check supports the claim for this chip and build. It is not a proof, and it says nothing about power or
  electromagnetic side channels.
- 4.0.3 also fixes a timing leak in EdDSA signatures, which this project does not use.
- Monocypher leaves the all-zero check to its caller. The wrapper does it, in constant time.
- Assembly for Cortex-M would be faster, but it is harder to review. It remains an option for later.

## Key page and provisioning

```powershell
python tools/provision.py --port-a COM15 --port-b COM16
```

- **Layout version 2** at `0x0807C000`: own ML-KEM key (2400), peer's ML-KEM key (1184), own X25519 private key (32),
  peer's X25519 public key (32). The checksum is still SHA-256, as in v1; it was never a CRC.
- **A v1 page is refused** with the status `V1_KEY_PAGE`, in the `boot` line and in the answers to `PROV STATUS` and
  `REKEY`. Seen on both boards before they were provisioned again.
- **Keys:** the tool makes only the kind of key that is missing. Here it kept the ML-KEM keys and added X25519 keys. For
  all new keys, delete `keys/` first.
- After the board tests, all captures and all files that git would pick up were searched for pieces of every key: none
  found.

## Results compared with v1

v1 was measured again on the same day, with the same script, just before the change.

| | v1 | v2, 8a | v2, final | Final against v1 |
| --- | ---: | ---: | ---: | ---: |
| 100 handshakes, REKEY to CONFIRMED, median (ms) | 61.01 | 124.55 | **82.11** | +21.1 |
| ... maximum (ms) | 61.12 | 124.67 | **82.29** | +21.2 |
| Program start to CONFIRMED (ms) | 62 | 126 | 104 | +42 |
| Longest pass of node B's main loop (ms) | not measured | not measured | 21.65 | – |
| Longest pass of node A's main loop (ms) | not measured | not measured | 33.52 | – |
| Highest tested rate without loss, a rekey every 0.5 s (frames/s) | 2000 | 500 | **2500** | higher |
| CAN FD frames per handshake | 41 | 42 | 42 | +1 |
| All five messages on the bus, median (ms) | 13.76 | 14.15 | 14.18 | +0.4 |
| Peak stack, both nodes (bytes) | 22152 | 22224 | 22232 | +80 |
| Flash, whole program, node A / B (bytes) | 48344 / 49787 | 54507 / 55974 | 55435 / 56978 | +7091 / +7191 |
| Static RAM, whole program, node A / B (bytes) | 18369 / 15755 | 18657 / 16011 | 18921 / 17811 | +552 / +2056 |

| X25519 on the board, 100 runs | Median | Maximum |
| --- | ---: | ---: |
| Ephemeral key pair, with the TRNG (ms) | 10.996 | 10.998 |
| Shared secret (ms) | 10.311 | 10.312 |

- **What is left in the handshake** is one X25519 operation per node, ss_e. That accounts for the 21 ms.
- **From a cold start** the gain is smaller. Node A computes ss_s and its first ephemeral pair before it can go on.
- **The rate** is the one asked for. Node A does not send while it computes, so at 2500 the average received was 2214/s.
  v1 was measured in the same way. At 3000 frames/s 18 frames were lost, because 22 ms then fill the ring.
- **Node A's** longest step is ss_e, decapsulation and encapsulation in one go. Its frames pause for that time, far below
  the 200 ms of the fail-safe.

## Board tests

| Test | Result |
| --- | --- |
| Crypto vectors on the board, 14 of them new for X25519 | 2222 of 2222 checks |
| 100 handshakes | 100 confirmed at the first try |
| Fail-safe while the nodes compute a handshake, 100 trials | **200.000 to 200.002 ms**; node B was busy in 27 of them, and its main loop noticed after up to 221.0 ms |
| 120 rekeys at random moments, 50 frames/s | 2474 frames accepted; 0 `BAD_TAG`, 0 lost |
| 100 restarts of node B alone | 0 `BAD_TAG`, 0 lost; 475 frames `NO_SESSION` before the new session (452 in 8a) |
| Node B / node A restarted, 3 times each | Secured again after 116 / 104 ms |
| Each node cut off the bus, up to 90 s | Fail-safe after 200.0 ms; back within 13 ms |
| ISO-TP, 1000 messages of 1153 bytes each way, then 200 both ways at once | All intact |
| Dashboard: every button, 20 s of frames | Passed |

`attack_test.py`, 60 s per line:

| Mode | Node B | Attack frames | Rejected | Acted on | Normal frames accepted | Lost | `BAD_TAG` on normal frames |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| NORMAL | PROTECTED | 0 | 0 | 0 | 3026 | 0 | 0 |
| SPOOF | PROTECTED | 600 | 600 | 0 | 3025 | 0 | 0 |
| REPLAY | PROTECTED | 600 | 600 | 0 | 3025 | 0 | 0 |
| TAMPER | PROTECTED | 600 | 600 | 0 | 3025 | 0 | 0 |
| HS_REPLAY | PROTECTED | 460 | 460 | 0 | 3024 | 0 | 0 |
| NORMAL | UNPROTECTED | 0 | 0 | 0 | 3025 | 0 | 0 |
| SPOOF | UNPROTECTED | 600 | 600 | 600 | 3025 | 0 | 0 |
| REPLAY | UNPROTECTED | 600 | 600 | 600 | 3025 | 0 | 0 |
| TAMPER | UNPROTECTED | 600 | 600 | 600 | 3025 | 0 | 0 |
| HS_REPLAY | UNPROTECTED | 460 | 460 | 460 | 3025 | 0 | 0 |

All 92 replayed handshakes were refused.

**Faults found on the way,** both in node B's telemetry and not in the link. Each time the suite failed on "missing" frames
that node B had in fact accepted:

- **8a:** 47 frames in each HS_REPLAY line. Node B left out frames that were *checked* within 10 ms of the last one, and
  after a long step waiting frames are checked at once. It now goes by their arrival.
- **8b:** one frame. The idle work after a handshake can delay node A's first frame, so the second follows within 10 ms.
  Node B now also reports such a close pair. The suite also checks node B's own loss counter now.

The table is from the full run after both fixes.

Logs (not in git), all `.txt` in `captures/`:

- Final firmware: `measure_20261226_211946`, `handshake_20261226_212223`, `attack_20261226_212253`, `rekey_20261226_213810`.
- 8b before the last telemetry fix: `isotp_20261226_205453`, `attack_20261226_205818` (failed, one frame).
- 8a: `crypto_20261226_195445`, `handshake_20261226_201331`, `attack_20261226_195641` (failed), `attack_20261226_201406`,
  `rekey_20261226_202951`, `measure_20261226_203535`. v1: `handshake_20261226_194532`.

## Host tests

17 of 17 pass, normal and sanitizer. New:

| Area | Cases |
| --- | --- |
| X25519 | RFC 7748 sections 5.2 (1 and 1000 iterations) and 6.1; all 518 Wycheproof cases; TRNG failure |
| All-zero output | The 31 Wycheproof cases with that result are refused; low-order points as X_A, X_B or static key end the handshake on either node |
| Handshake | K recomputed from the spec; each of the four secrets matters; **every single byte** of HELLO, CT_A and CT_B after the type changed in turn: CONFIRM fails and no node gets a session |
| Keys | Wrong X25519 key of either kind on either node; v1 key page; HELLO of v1 ignored |
| Work done ahead (8b) | Pairs made ahead are the ones sent, used once, never reused after a failure; no pair ready; TRNG failure in idle time; ss_s wiped with the keys |
| Receive ring (8b) | Every frame once and in order over both queues; overflow; frames of another length |
| Wiping | Ephemeral keys and shared secrets are gone before the confirmations, and after an aborted attempt |

- RFC 7748's vector with 1,000,000 iterations passed once, by hand (86 s): `test_x25519 --million`.
- 33 faults put into copies of the code are all caught, 16 of them for 8b. Three were missed at first (wiping of x_A,
  length of a frame in the ring), so tests were added.
- The full mlkem-native 2.1.0 release was tested again in WSL: 435 NIST ACVP cases and 202 Wycheproof cases pass.

## Known limits

- **Forward secrecy rests on X25519 alone.** Someone who records traffic, later gets the nodes' long-term keys and has a
  quantum computer could compute old session keys. **The impact is low, because SecureCAN authenticates but does not
  encrypt:** the recorded frames were readable anyway, and the key of a finished session cannot forge frames in a new one.
  An ephemeral ML-KEM key would close the gap.
- If ML-KEM is broken and one node's X25519 private key leaks, others can pose as its peer towards that node.
- X25519 is portable C. A handshake takes about a third longer than in v1.
- ss_s now stays in RAM while the node runs. The static private key it comes from is in flash all the time, so this
  exposes nothing that was safe before.
- Wiping ss_s is tested on the host. A damaged key page was not produced on the boards.
- Pulling the CAN cable and node B's button are still to be tested by hand, as in Phase 7.

## To repeat it

```powershell
python tools/crypto_test.py --node A --sn <SN> --port COM15     # then flash and run the others
python tools/handshake_test.py --sn-a <SN> --port-a COM15 --sn-b <SN> --port-b COM16
python tools/attack_test.py --sn-a <SN> --port-a COM15 --sn-b <SN> --port-b COM16
python tools/measure.py --sn-a <SN> --port-a COM15 --sn-b <SN> --port-b COM16
# with the dashboard running:
python tools/rekey_test.py --sn-a <SN> --sn-b <SN>
```
