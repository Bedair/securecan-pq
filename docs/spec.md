# SecureCAN PQ – quantum-safe CAN FD on STM32C5 – engineering spec

Dec 17, 2026 · @Mohamed

## Overview

SecureCAN PQ shows quantum-safe, end-to-end authenticated CAN FD messaging between two STM32C5 ECUs. At every power-up the nodes agree a fresh 256-bit session key with a hybrid of ML-KEM-768 (FIPS 203) and X25519 (RFC 7748) over the CAN FD bus, then protect every frame with a hardware AES-256-CMAC tag. Spoofed, replayed and tampered frames are rejected live, and the cost of both the handshake and per-frame protection is measured on the boards. It is the entry for the [STM32Cube Innovation Challenge](https://www.elektormagazine.com/stm32cube-innovation-challenge) (Elektor × ST), due 2027-02-14 on Elektor Labs.

**Pitch:** post-quantum key agreement and SecOC-style message authentication on a low-cost Cortex-M33, with no external security chip.

**Why quantum-safe:** a large quantum computer would break RSA, ECC and ECDH, the public-key algorithms today’s key exchange relies on, while AES with 256-bit keys stays strong ([X-CUBE-PQC](https://www.st.com/en/embedded-software/x-cube-pqc.html)). Vehicles built now stay in service for well over a decade, and ST reports that regulators in Europe and the US are starting to ask for quantum-resistant IoT ([ST blog](https://blog.st.com/?p=42588)).

**Why hybrid:** ML-KEM is young. Combined with X25519, the session key stays secret if either of the two is broken. This is protocol v2; v1 used ML-KEM-768 alone.

**Why it scores on the five judging criteria**

- Creativity and innovation: post-quantum key agreement over CAN FD on an entry-level MCU, shown as a live before/after attack demo.
- Technical excellence: ML-KEM-768 split across CAN FD frames with ISO-TP, HKDF key derivation, hardware AES-256-CMAC, all measured against a software baseline.
- Functionality and practicality: maps to UNECE R155, AUTOSAR SecOC and the coming PQC migration of long-lived vehicles.
- Aesthetics and UX: a brake light that visibly obeys or ignores attacks, plus a live dashboard showing the handshake and every frame in green or red.
- Documentation: threat model, handshake protocol, frame format, measurements and limitations on Elektor Labs.

**In scope:** two NUCLEO-C562RE nodes on one CAN FD bus; a mutually authenticated hybrid X25519 + ML-KEM-768 handshake over ISO-TP at every boot; HKDF-SHA-256 session key; AES-256-CMAC tag + freshness counter; spoof, replay, tamper and handshake-replay attacks; protection on/off toggle; PC dashboard over USB virtual COM; measured performance.

Also in scope since Phase 9: rotation of the static keys, made on the chip and certified with an LMS signature. Since Phase 10: firmware updates over CAN FD and UART, signed with LMS, with A/B slots, trial boot and rollback protection (in the style of UNECE R156).

**Stretch goal:** forward secrecy with an ephemeral ML-KEM key.

**Out of scope (documented as future work):** security gateway with two trust zones, Ethernet reporting, HUK key wrapping, availability / bus-flooding protection, side-channel hardening, production key provisioning.

## System architecture

Two identical NUCLEO-C562RE boards share one CAN FD bus: Node A signs and sends, and can also inject attacks; Node B verifies every frame before it touches the brake light. At every power-up they first run a hybrid X25519 + ML-KEM-768 handshake over the same bus to agree a session key. Security is end to end, as in AUTOSAR SecOC, so no gateway is needed.

*Diagram: Node B acts only on frames under a quantum-safe session key (SecureCAN PQ · two nodes, one bus, one dashboard)*

+ Node A · sensor + attacker · Button: brake pedal
  + Brake pedal + speed ramp, every 20 ms
  + ML-KEM key + AES-256-CMAC sign
  + FDCAN TX + injected attacks
+ Node B · actuator + enforcement · Button: PROTECTED ↔ UNPROTECTED
  + FDCAN RX into ring buffer
  + ML-KEM key + CMAC verify (highlighted)
  + Brake light (LD1), fail-safe
+ PC dashboard · green/red frame log, timing, CLI
+ Brake pedal + speed ramp, every 20 ms → ML-KEM key + AES-256-CMAC sign
+ ML-KEM key + AES-256-CMAC sign → FDCAN TX + injected attacks
+ FDCAN RX into ring buffer → ML-KEM key + CMAC verify
+ ML-KEM key + CMAC verify → Brake light (LD1), fail-safe
+ FDCAN TX + injected attacks → FDCAN RX into ring buffer: CAN FD + ISO-TP
+ Node A · sensor + attacker → PC dashboard: USB VCP
+ Node B · actuator + enforcement → PC dashboard: USB VCP

Both boards report to one PC page over their ST-LINK virtual COM ports; the accented box is the single enforcement point.

## Hardware and BOM

The only new purchase is two NUCLEO-C562RE boards; everything else is a parts-bin item. The C562RE Nucleo-64 carries an onboard CAN FD transceiver and connector ([UM3615](https://www.st.com/resource/en/user_manual/um3615-stm32c5.pdf)), and the STM32C562 has an AES accelerator, HASH/HMAC and a true RNG ([product page](https://www.st.com/en/microcontrollers-microprocessors/stm32c562re.html)).

| Qty | Part | Role | Status |
| --- | --- | --- | --- |
| 2 | NUCLEO-C562RE | Node A (sensor + attacker), Node B (actuator) | To buy — check ST eStore / RS stock |
| 1 | Twisted-pair cable, \~30 cm | CAN FD bus between the two connectors | Parts bin |
| 0 | 120 Ω resistor | Not needed: each board has a 120 Ω resistor (R29), enabled by jumper JP9, which is off by default | Fit JP9 on both boards |

**Wiring**

- Bus: CN18 pin 1 (CANH), pin 2 (CANL) and pin 3 (GND) wired pin-to-pin between the two boards’ push-in CAN FD connectors. FDCAN uses PB9 (TX) and PB8 (RX); drive PE2 low to put the transceiver in high-speed mode (high = standby). Exactly two 120 Ω terminations on the bus (measure \~60 Ω between H and L with power off).
- Node A: the user button on the board is the brake pedal. Node B: LD1 on the board is the brake light. Nothing to wire.
- Both boards: USB to the PC (ST-LINK virtual COM carries telemetry and commands).

Pin choices are made in STM32CubeMX2 and recorded in `docs/pinout.md`.

## Security design

Security rests on two layers: a mutually authenticated hybrid X25519 + ML-KEM-768 handshake that gives both nodes a fresh 256-bit session key at every power-up, and a 64-bit AES-256-CMAC tag plus 32-bit freshness counter on every application frame.

**Threat model**

| Attacker can | Defence | Demonstrated by |
| --- | --- | --- |
| Inject frames with a forged payload (no key) | CMAC tag check | Spoof attack |
| Record a valid frame and send it again later | Strictly increasing freshness counter | Replay attack |
| Change bits in a valid frame in transit | CMAC covers ID, Data ID, payload, counter | Tamper attack |
| Replay a recorded handshake and old frames from an earlier session | Fresh encapsulation by each side makes every session key new; key confirmation fails | Handshake-replay attack |
| Pretend to be a node during the handshake | Only the holder of the pinned ML-KEM decapsulation key and the pinned static X25519 key can derive the session key | Unit tests with a wrong static key of each kind |
| Use a future quantum computer to recover a node’s long-term private key from its public key, then impersonate it | The key also needs `ss_1` and `ss_2`, which rest on long-term ML-KEM-768 keys | Design argument in the write-up |
| Break ML-KEM-768 with a new attack | The key also needs `ss_e` and `ss_s` from X25519 | Design argument in the write-up |
| Send a low-order X25519 point to force a known shared secret | An all-zero X25519 output aborts the handshake | Unit test |
| Push the nodes back to v1 | There is no v1 code, no negotiation and no fallback; a v1 HELLO has another length and is ignored | Unit test |
| Send frames with a far-future counter to burn the window | Acceptance window (max jump ahead) | Unit test |
| Give a node wrong public keys for its peer during a rotation | Only a certificate signed with the LMS key is accepted; the public keys travel to the signer under the session key | Forged-certificate attack |
| Send an old, genuine certificate again to bring back old keys | A key version must be higher than the stored one | Replayed-certificate attack |
| Send a genuine certificate of another node | The signed node ID must be the node whose rotation runs | Wrong-node attack |
| Send a forged or changed firmware image | LMS signature over the manifest, SHA-256 over the image; both checked before activation and at every boot | Forged-image attack |
| Send an old, genuine image with a known weakness | Security version in the manifest, never lower than the one stored on the node | Rollback-image attack |
| Send the image of the other node or of other hardware | Node ID and hardware ID in the signed manifest | Wrong-node attack |
| Activate an update while driving | Only with the brake pressed, checked by both nodes; the request is authenticated with the session key | Refused activation |
| Cut the power in the middle of an update | The running image is never touched; a new one counts only once it is complete, and stays only once it has had a session | 50 resets at random points |
| Cut the power in the middle of a rotation | Two key page slots; a slot counts only once it is complete and marked valid | 50 resets at random points |
| Forge REQUEST to make Node A rekey again and again | Rate limit with backoff; the running session stays valid until a new one confirms | Unit test |

Accepted limitation: REQUEST is not authenticated, because Node B has no key when it sends it. A forged REQUEST can trigger extra rekeys, at most one per 2 seconds. If it keeps coming, that soon drops to one per 32 seconds; an attacker who pauses for 10 seconds each time gets one per 10 seconds. It cannot reveal keys or break the running session. While it goes on, a restarted Node B may wait up to 32 seconds for its new session.

Not covered, and stated as such in the write-up: bus flooding / error-frame DoS, physical key extraction from a captured board, a compromised node that holds the keys, side channels, and certification of the implementation.

**Provisioning (once, on the PC)**

- `tools/provision.py` generates one ML-KEM-768 key pair and one static X25519 key pair (`s_A`/`S_A`, `s_B`/`S_B`) per node.
- Each node receives its own decapsulation key (2400 bytes), its peer’s encapsulation key (1184 bytes), its own X25519 private key (32 bytes) and its peer’s X25519 public key (32 bytes) over the virtual COM `PROV` command, stored in a dedicated flash page and never printed back.
- The key page has layout version 3: it holds the version number of each node’s keys, a SHA-256 checksum, and a valid mark written last. The firmware refuses older layouts and reports `OLD_KEY_PAGE`; it then has no session until it is provisioned again. Both boards are always provisioned together, with a key version higher than any they hold.
- Two LMS public keys are trust anchors: one for key certificates, one for firmware. `tools/provision.py` writes the first into a flash page of its own, `tools/install.py` the second together with the bootloader; both through the ST-LINK. No code on the node writes these pages, so they can be changed neither over CAN nor over UART.
- Readout protection (RDP) is enabled after provisioning. HUK key wrapping is the production path (future work).

**Handshake (every power-up, and on `REKEY`)**

1. A takes a new ephemeral pair `x_A`/`X_A` (see “X25519 work done ahead”). A → B, HELLO: `nonce_A` (16 bytes) and `X_A` (32 bytes).
2. B takes a new ephemeral pair `x_B`/`X_B` and computes `ss_e = X25519(x_B, X_A)`. B → A, CT\_A: `ct_A = Encaps(ek_A)` (1088 bytes), `nonce_B` (32 bytes) and `X_B` (32 bytes). B keeps `ss_1` and `ss_e`, and wipes `x_B`.
3. A computes `ss_e = X25519(x_A, X_B)` and decapsulates `ct_A` → `ss_1`. A → B, CT\_B: `ct_B = Encaps(ek_B)` (1088 bytes), which gives `ss_2`.
4. B decapsulates `ct_B` → `ss_2`. Both nodes already have `ss_s = X25519(s_A, S_B) = X25519(s_B, S_A)`.
5. Both derive `K_session = HKDF-SHA-256(salt = nonce_A ‖ nonce_B, IKM = ss_1 ‖ ss_2 ‖ ss_e ‖ ss_s, info = "SecureCAN-PQ v2" ‖ SHA-256(transcript))`, 32 bytes, used as the AES-256 key. The transcript is HELLO ‖ CT\_A ‖ CT\_B as sent, so it includes `X_A` and `X_B`. Ephemeral private keys and all shared secrets are wiped right after, except `ss_s`, which each node keeps in RAM.
6. Key confirmation: each side sends `CMAC(K_session, role ‖ transcript hash)`. Application traffic starts only when both confirmations verify.

**Rules for X25519:** an all-zero output (RFC 7748, section 6.1) ends the handshake, for `ss_e` and `ss_s` alike. Private keys and nonces come from the TRNG only.

**X25519 work done ahead** (changes no message and no key):

- `ss_s` is the same in every handshake. Each node computes it once at boot, after the key page has passed its check, and keeps it in RAM. It is as secret as the static private key: never printed, logged or sent. It is wiped when the key page is replaced or fails its check.
- The ephemeral pair for the next handshake is generated in idle time: after boot and after each handshake. Each pair is used once and then wiped, also when the handshake fails. If a handshake starts before a pair is ready, the pair is generated then.
- Idle work runs in the main loop, only while no handshake runs and no received frame waits. The interrupts for reception and fail-safe keep running.

**Size of `nonce_A`** (confirmed by the owner)**:** 16 bytes, not 32 as in v1. HELLO must fit one 64-byte CAN FD frame, and 2 bytes ISO-TP header + 1 byte type + 32 bytes `X_A` leave at most 29. 128 random bits do not repeat in practice, and `X_A` is fresh in every handshake too.

**No downgrade:** the firmware speaks only v2. There is no version negotiation, and the label in `info` keeps v1 and v2 keys apart.

Only B can open `ct_B` and only A can open `ct_A`, and the key needs both secrets, so each side is authenticated by the other. `ss_s` does the same with X25519: only the holders of `s_A` and `s_B` can compute it. Each side’s fresh encapsulation randomness makes every session key new, so a replayed handshake cannot recreate an old key. After a later leak of the long-term keys, past sessions stay secret as long as X25519 holds, because `ss_e` comes from ephemeral keys only. Against an attacker who also has a quantum computer they do not; an ephemeral ML-KEM key from A (+1184 bytes) would add that as a stretch goal. Until a handshake completes, Node B stays in fail-safe.

**Key rotation** (Phase 9; details in `docs/phase9.md`)

A node replaces its static ML-KEM-768 and X25519 keys while the link runs. The new private keys are made on the chip and never leave it. The new public keys count only with a certificate signed with LMS (RFC 8554), a hash-based signature that a quantum computer does not break.

- **Trust anchor:** an HSS public key with one level (60 bytes), parameters `LMS_SHA256_M32_H15` and `LMOTS_SHA256_N32_W8` (H10 in Phase 9). A signature is 1616 bytes, and one key signs 32768 certificates. W4 would verify about nine times faster, but its signature is 1056 bytes longer. Verification runs in slices beside the normal work, so the shorter message was chosen.
- **Certificate:** node ID (1) ‖ key version (4, little-endian) ‖ `ek` (1184) ‖ `S` (32) ‖ HSS signature (1616), 2837 bytes. Signed: `"SecureCAN-PQ cert v1"` ‖ node ID ‖ key version ‖ `ek` ‖ `S`.
- **Signer:** `tools/lms_signer.py` on the PC. An LMS key must never sign twice with the same one-time key, so the signer records an index as used, in a state file and in a journal, and syncs both to disk before it signs. It refuses to run if either is missing or if they disagree. The key for certificates and the key for firmware are in separate folders, each with its own state; neither signs for the purpose of the other.

```
 PC                         Node A                               Node B
 ROTATE B, version  --UART--> ROTATE ----------- CAN ----------> new key pairs, pending in RAM
                    <--UART-- <----------------- CAN ----------- KEYS: ek', S'
 signs (state first)
 CERT               --UART--> CERT ------------- CAN ----------> 
                              verifies in slices                 verifies in slices
                              <----------------- CAN ----------- RESULT
                              rekey with the new set (USE, then the normal handshake)
                              writes slot, marks valid           writes slot, marks valid
                              SETTLED <--------- CAN ----------> SETTLED
                              erases the old slot                erases the old slot
```

For Node A’s own keys the flow is the same, except that A makes the keys and ROTATE only announces the rotation to B.

- A certificate is accepted only if its node ID is A or B, its version is higher than the stored one, its signature is right, and it belongs to the rotation that is running; the node whose keys change also compares the public keys with its own. Checks run in that order. Every rejection is counted by reason.
- ROTATE, KEYS, RESULT and SETTLED carry an 8-byte CMAC under the session key over `"SecureCAN-PQ rot"` ‖ sender ‖ message. Without it, an attacker on the bus could swap the new public keys before the PC signs them. The certificate needs none.
- Until the handshake with the new keys confirms, nothing in flash changes. Any failure (a rejected certificate, a missing answer, three failed handshakes, another handshake in between) ends the rotation: both nodes keep the old keys and wipe the pending ones.
- After CONFIRM each node writes the new set to its free slot and marks it valid. It erases the old slot only when the peer has said, under the new session key, that it too has stored the set (SETTLED). So at every moment both nodes hold at least one set in common.
- A node that finds two valid sets at boot starts with the higher version. If a handshake fails it tries the other set. Node A then says which one it uses, in a USE message before HELLO. USE is not authenticated; a forged one can only make a handshake fail. The session that confirms settles which set stays.
- SPEED\_CMD goes on under the old session. One slice of the verification takes at most 1.6 ms.

Key page: magic (4) ‖ layout version 3 (1) ‖ node (1) ‖ 0 (2) ‖ version of A’s keys (4) ‖ version of B’s keys (4) ‖ keys (3648) ‖ SHA-256 (32) ‖ valid mark (16).

**Limits of the rotation:** the PC and its USB link to Node A are trusted. Whoever controls that link can still load a whole key page with `PROV`, as before. A backup of the signer’s state file and journal together, put back later, cannot be detected. RDP and write protection of the anchor page are not enabled yet.

**Firmware update** (Phase 10; details in `docs/phase10.md`)

A node takes a new program while it goes on working, checks it completely, and starts it only at standstill. The bootloader checks it again at every start.

- **Two slots by bank swap.** The flash has two banks of 256 KB, and the option bit SWAP\_BANK decides which one is mapped at 0x08000000 (RM0522, 6.3.11). So one image fits both slots, and the bank that does not run can be written while the program runs from the other. A reset or power loss while the option is written keeps the old value.
- The boot address is fixed, so **each bank holds the same bootloader**. Both copies are written through the ST-LINK only; no code on the node can write them.

| Page in each bank | At offset | Content | Written by |
| --- | --- | --- | --- |
| 0–1 | 0x00000 | Bootloader; its last 128 bytes: the trust anchor for firmware | ST-LINK |
| 2 | 0x04000 | Slot: signed manifest and marks | Update |
| 3–26 | 0x06000 | Slot: image, up to 192 KB | Update |
| 27 | 0x36000 | Log of security versions | Firmware |
| 28 | 0x38000 | Trust anchor for key certificates, the same in both banks | ST-LINK |
| 29, 30 | 0x3A000 | Key page slots | Firmware |
| 31 | 0x3E000 | Not used | – |

- **Key pages:** the firmware writes a new key set into the bank that does not run, so that the program is not held up.
- **Manifest** (68 bytes): `"SecureCAN-PQ fw v1"` (18) ‖ node ID (1) ‖ format 1 (1) ‖ hardware ID (4) ‖ image version (4) ‖ security version (4) ‖ image size (4) ‖ SHA-256 of the image (32); numbers little-endian. The HSS signature (1616) over all of it follows.
- **A manifest is accepted** only for the right node and hardware, a security version not lower than the stored one, an image version higher than the running one, a size that fits, and a right signature. Checked in this order, before anything is erased. Every rejection is counted by reason.
- **Marks**, each 16 bytes, written once: COMPLETE (the node has checked the whole image), ACTIVATED, STARTED (by the bootloader, before the first start), CONFIRMED (by the image itself after its first handshake).
- **The bootloader** takes the valid image with the highest version that is either CONFIRMED, or ACTIVATED and not yet STARTED. It checks manifest, signature and SHA-256 with the hardware HASH, swaps the banks if needed, and starts it. So an image that resets before it has confirmed itself is never started again, and the previous one comes back. Without a valid image it stays in the bootloader.
- **Watchdog:** the bootloader starts the independent watchdog, 2 s for a confirmed image and 40 s for a trial. An image refreshes it only once it is confirmed. (40 s, because Node A may answer a REQUEST only after 32 s.)
- **Security version:** a confirmed image writes its own one into the logs of both banks if it is higher than all entries there. If the power fails between the two writes, the next start of the firmware makes them equal. From then on no image below it is accepted or started.
- While the bootloader runs, LD1 blinks fast, as in the fail-safe; Node B’s output starts in the fail-safe state anyway.

```
 PC                         Node A (gateway)                     Node B
 34 manifest, signature ----> brings each request -- CAN ------> checks it, erases its free slot
 36 n, 2048 bytes ----------> to its target, and --------------> writes the block
 ...                          the answer back
 37 ------------------------> --------------------------------> reads it all back, SHA-256, COMPLETE
 31 activate ---------------> only with the brake pressed -----> only if its last valid frame says brake:
                                                                 ACTIVATED, reset, bootloader, trial, handshake,
                                                                 CONFIRMED
```

- Services in the style of UDS (ISO 14229): 0x34 RequestDownload, 0x36 TransferData with a block sequence counter, 0x37 RequestTransferExit, 0x31 RoutineControl for the activation. Answers: service + 0x40, or 0x7F ‖ service ‖ UDS code ‖ our reason.
- On CAN each of these messages ends with a counter (4) and an 8-byte CMAC under the session key over `"SecureCAN-PQ upd"` ‖ sender ‖ message ‖ counter. The image is signed anyway; this stops an attacker on the bus from erasing the free slot or activating at will.
- A block that is repeated with the same sequence counter is answered again and not written twice.
- Node A updates itself the same way, with the messages from the UART and without CAN.
- **Limits:** the bootloader and the anchors cannot be updated in the field. A node without a session can be updated only through its own UART (Node A) or the ST-LINK.

**Rekeying and REQUEST**

- Make before break: each node keeps its current session until a new handshake confirms. Node B switches first, so it also accepts the previous session until the first valid frame under the new one arrives. A failed or replayed handshake therefore never interrupts the link. Node A sends no application frame from CONFIRM\_A until CONFIRM\_B (at most 50 ms), because a Node B that has restarted no longer has the previous key.
- Node A cannot notice that Node B has restarted. So while Node B has no session, it sends REQUEST (type 6, 1 byte) every second, and Node A answers with a new handshake.
- Node A answers at most one REQUEST per 2 seconds. The gap doubles on every repeat, up to 32 seconds, and is reset after 10 seconds without a REQUEST. While a handshake is running, REQUEST is ignored.

**Message authentication**

- Algorithm: AES-256-CMAC (NIST SP 800-38B), the MAC used by AUTOSAR SecOC, keyed with `K_session`. Chosen over GMAC because GMAC fails badly if a nonce ever repeats.
- Implementation: CMAC built on the hardware AES block (ECB/CBC operations from HAL2, 256-bit key), subkeys derived once per session. If HAL2 exposes a native CMAC mode, use it.
- MAC input: `CAN ID (4 B) ‖ Data ID (2 B) ‖ payload ‖ freshness (4 B)`. Binding ID and Data ID stops a valid tag being reused on another message.
- Tag: truncated to the leftmost 64 bits; compared in constant time.
- Baseline: a pure-software AES-256-CMAC build of the same code path, for the hardware-vs-software comparison.

**Freshness**

- Every session starts with a new key, so the counter restarts at 0 each session and needs no flash persistence: a counter value never repeats under the same key.
- Node B accepts a frame only if `last < counter <= last + 4096`.
- Counter close to 2^31 triggers a rekey.

**Crypto libraries**

- ML-KEM-768: mlkem-native v2.1.0 from the PQ Code Package (pinned commit, unmodified), with its portable C arithmetic and XKCP's ARMv7-M assembly for Keccak behind its FIPS 202 backend interface (`phase11.md`), or its own portable Keccak with one build option. Final choice: it passes its KATs, NIST ACVP and Wycheproof suites on the host, and ST’s X-CUBE-CRYPTOLIB does not list the STM32C5 series.
- X25519: Monocypher 4.0.3 (pinned release, portable C, unmodified). Reasons in `docs/phase8.md`.
- HKDF and SHA-256: the C562’s hardware HASH/HMAC block.
- AES-256: the C562’s hardware AES accelerator (128- and 256-bit keys, [product page](https://www.st.com/en/microcontrollers-microprocessors/stm32c562re.html)).
- Spoof mode on Node A uses a random attacker key, so the attacker never touches the real keys.

## CAN FD frame format

Application frames are 16 bytes (a valid CAN FD length); handshake messages are up to 1153 bytes and key certificates 2838 bytes. Both travel as ISO-TP (ISO 15765-2) messages over CAN FD with 64-byte frames, so CT\_A takes 19 CAN FD frames and CT\_B 18 (a first frame carrying 62 bytes, then consecutive frames of up to 63). Bus timing starts at 500 kbit/s nominal and 2 Mbit/s data phase with bit-rate switching; higher data rates are a stretch test.

**Secured application frame (little-endian)**

| Bytes | Field | Notes |
| --- | --- | --- |
| 0–3 | Payload | Message-specific, see below |
| 4–7 | Freshness counter | uint32, full value, restarts at 0 each session |
| 8–15 | Tag | Leftmost 64 bits of AES-256-CMAC |

The Data ID is not transmitted; both nodes look it up from the CAN ID and include it in the MAC input.

**Messages**

| CAN ID | Name | Direction | Transport | Content |
| --- | --- | --- | --- | --- |
| 0x100 | SPEED\_CMD (Data ID 0x0001) | A → B | Single frame, every 20 ms | uint16 speed 0–1000 ‰, uint8 flags (bit0 brake), uint8 reserved |
| 0x700 | HS\_A2B | A → B | ISO-TP | 1-byte type + HELLO (`nonce_A` ‖ `X_A`, 48 B), CT\_B (1088 B) or CONFIRM\_A (8 B); for key rotation also ROTATE, CERT (2837 B), SETTLED and USE; for firmware updates 0x34, 0x36 (2062 B), 0x37 and 0x31; also A’s ISO-TP flow control for B→A transfers |
| 0x701 | HS\_B2A | B → A | ISO-TP | 1-byte type + CT\_A with `nonce_B` and `X_B` (1152 B) or CONFIRM\_B (8 B), or REQUEST (type byte only); for key rotation also KEYS (1229 B), RESULT and SETTLED; for firmware updates the answers; also B’s ISO-TP flow control for A→B transfers |

Attack frames reuse ID 0x100, so the receiver cannot filter them by ID; it must rely on the tag and the counter.

## Firmware architecture

Both nodes run one bare-metal code base (no RTOS) built with STM32CubeMX2, HAL2 and STM32CubeIDE for VS Code; a compile-time `NODE_ROLE` selects initiator/sender (A) or responder/receiver (B). All security logic lives in shared modules so it is written and tested once, on the PC and on the boards.

**Shared modules (`lib/`)**

| Module | Responsibility |
| --- | --- |
| `mlkem` | Thin wrapper over the chosen ML-KEM-768 library: `encaps`, `decaps`, KAT hook |
| `x25519` | Thin wrapper over the X25519 library: key pair from the TRNG, shared secret with the all-zero check |
| `kdf` | HKDF-SHA-256 on the hardware HASH/HMAC block, plus SHA-256 transcript hash |
| `handshake` | Initiator and responder state machines, timeouts, retries, key confirmation |
| `lms` | HSS/LMS signature check (RFC 8554) in small steps; hash function chosen by the caller |
| `rotate` | Key rotation: messages, certificate checks, commit, and the choice between two key sets |
| `image` | Firmware image: manifest checks, slot marks, log of security versions; used by the bootloader and by `update` |
| `boot` | The bootloader’s choice: which slot to start, swap or stay |
| `update` | Firmware update: UDS-style services, writing the free slot, activation, and Node A’s part as gateway |
| `isotp` | ISO-TP over CAN FD: 64-byte frames, segmentation, reassembly, flow control |
| `secoc` | `secoc_sign()` and `secoc_verify()`: MAC input, tag, freshness rules |
| `cmac_hw` | AES-256-CMAC on the hardware AES block, subkeys cached per session |
| `cmac_sw` | Software AES-256-CMAC, same API, for the baseline and unit tests |
| `freshness` | Per-session counter, window check, rekey trigger |
| `can_link` | FDCAN init (500 k / 2 M, BRS), TX queue, RX interrupt into a ring buffer, ID filters; PE2 low for the transceiver; optional extra ring for the 16-byte frames of one ID |
| `nvm` | Flash page slots (two in each bank) for the node’s ML-KEM decapsulation key and static X25519 key, and the peer’s two public keys; reads the trust anchor |
| `telemetry` | One JSON line per event over the ST-LINK virtual COM; counters, session state, bus load and CPU load every 250 ms |
| `cli` | `PROV`, `REKEY`, `STATS`, `MODE <name>`, `CRYPTO HW/SW`, `RESET_STATS`; for tests also `CUT <ms>` (off the bus) and `RESET <ms>` (reset by the watchdog); on Node A `ROTATE <A\|B> <version>`, `CERT` and `UDS` (update messages from the PC), and for tests on Node A, `RATE <frames/s>` and `HOLD <ms>` (no SPEED\_CMD) |
| `metrics` | DWT cycle counter timing of every crypto step, peak-stack watermark, CPU load from an idle-loop counter |

**Node A – initiator, sensor and attacker**

- At boot (and on `REKEY`) runs the initiator side of the handshake; no application frames before both confirmations pass.
- Then sends a signed SPEED\_CMD every 20 ms with the brake bit and the speed.
- The user button is the brake pedal: held = brake bit set, released = cleared.
- The speed is a synthetic ramp (100 to 900 ‰ and back in 8 s) for the dashboard’s speed panel. It never reaches 1000, so a speed of 1000 always comes from an attack.
- The dashboard selects one of five modes with the `MODE` command: NORMAL, SPOOF, REPLAY, TAMPER, HS\_REPLAY. The button does not change the mode. In every attack mode, legitimate frames keep flowing and attack traffic is injected on the same IDs, each attack frame directly after a legitimate one so that its effect lasts until the next (20 ms).
- SPOOF: speed 1000, brake set, tag made with a random attacker key, injected at 10 Hz.
- REPLAY: resends the valid frame captured when the mode was entered, unchanged, at 10 Hz.
- TAMPER: takes the latest valid frame, sets speed 1000 and the brake bit, keeps the original tag and counter, at 10 Hz.
- HS\_REPLAY: replays the HELLO and CT\_B messages and a burst of SPEED\_CMD frames recorded in the previous session.

**Node B – responder, actuator and enforcement point**

- Answers handshakes as responder; stays in fail-safe until a session is confirmed.
- RX ISR queues frames; SPEED\_CMD frames have a ring of their own (64 frames, enough for the longest handshake step at 2000 frames/s); the main loop verifies each one and only then updates the applied speed and the brake light.
- LD1 is the brake light: solid on for a valid brake command, off otherwise, fast blinking (5 Hz) in fail-safe.
- The user button toggles PROTECTED / UNPROTECTED. UNPROTECTED acts on any frame on 0x100 (still verifies and logs, so the dashboard shows what would have been rejected). The handshake is always enforced.
- Fail-safe: no valid SPEED\_CMD for 200 ms → speed 0 and brake applied, LD1 blinks fast. A hardware timer (TIM2) interrupt does this independently of the main loop, so an ML-KEM computation cannot delay it; the 200 ms count from the arrival of the last valid frame. Only a valid frame ends it.
- Each frame produces a telemetry event: accepted, or rejected with a reason (`BAD_TAG`, `STALE`, `TOO_FAR`, `NO_SESSION`), plus verify time in cycles. Each handshake reports its steps and timings.

## PC dashboard and telemetry

A Python tool reads both boards' virtual COM ports and serves one local browser page, so the judges see every frame turn green or red as it happens.

**Stack:** Python 3, `pyserial`, a small `FastAPI` + WebSocket server, one static HTML page with a canvas chart. No cloud, no install beyond `pip`.

**Page layout**

- Attack selector for Node A: NORMAL, SPOOF, REPLAY, TAMPER, HS\_REPLAY (sends `MODE`). This is the only way to start an attack in the demo.
- Header badges: Node A mode (NORMAL / SPOOF / REPLAY / TAMPER / HS\_REPLAY), Node B mode (PROTECTED / UNPROTECTED), crypto engine (HW / SW).
- Live frame log: newest first, ID, counter, payload, verdict in green or red with the reject reason.
- Counters: accepted, rejected by reason, frames per second.
- Timing: verify time in µs (last, mean, max) and a rolling histogram.
- Speed: commanded vs applied speed, and the brake light, so an attack that gets through in UNPROTECTED mode is visible as a spike.

**Handshake panel:** session state (NO\_SESSION / HANDSHAKE / CONFIRMED), time per step (X25519, encapsulate, decapsulate, HKDF, bus transfer), CAN FD frames used, session number and time since the last rekey, plus a REKEY button.

**Key rotation panel:** key versions on both nodes, state of the running rotation, buttons ROTATE A and ROTATE B, three attack buttons (forged certificate, replayed old certificate, certificate for the wrong node), and the certificates accepted and rejected by reason on each node.

**Firmware panel:** image version, security version, bank and state (CONFIRMED or TRIAL) of both nodes, progress of a download, buttons UPDATE A and UPDATE B, three attack buttons (forged, rollback and wrong-node image), and the images accepted and rejected by reason.

**Telemetry lines (one JSON object per line, 921600 baud; values illustrative)**

```
{"n":"B","t":"rx","id":256,"ctr":1042,"spd":512,"brk":0,"ok":1,"cyc":2310}
{"n":"B","t":"rx","id":256,"ctr":1041,"ok":0,"why":"STALE","cyc":2298}
{"n":"B","t":"stat","acc":5120,"bad_tag":37,"stale":12,"far":0}
{"n":"B","t":"sys","hs":"CONFIRMED","sess":7,"age_ms":8250,"crypto":"HW","load":0.72,"cpu":0.61}
{"n":"B","t":"fs","on":1,"why":"TIMEOUT","gap_us":200001,"seen_us":200012}
{"n":"A","t":"mode","mode":"REPLAY"}
{"n":"B","t":"hs","sess":7,"state":"CONFIRMED","x25519_cyc":0,"encaps_cyc":0,"decaps_cyc":0,"hkdf_cyc":0,"bus_us":0,"frames":42}
```

`load` is the calculated bus load and `cpu` the CPU load, both in percent. In `fs`, `gap_us` is the time from the last valid frame to the safe output. No line ever carries key material.

The dashboard sends CLI commands (`MODE`, `CRYPTO`, `RESET_STATS`, REKEY). Attacks are started only from there; the buttons are the brake pedal on Node A and the protection toggle on Node B.

## Demo script

The video runs about three and a half minutes: a quantum-safe handshake at power-up, the four attacks against an unprotected and then a protected receiver, and the measured cost.

1. **Power-up and handshake (0:00–0:30).** Power both boards. The dashboard shows the hybrid handshake step by step, the CAN FD frames it used and its total time, then CONFIRMED. Press Node A’s button, the brake pedal: the brake light on Node B follows. The speed panel shows the ramp, every frame is green.
2. **Unprotected (0:30–1:10).** Press Node B’s button → UNPROTECTED. On the dashboard, select SPOOF, then TAMPER: the brake light flickers although nobody touches the pedal, and the applied speed jumps to 1000. Then hold the pedal, select REPLAY and release: the old brake command keeps flashing the light. The dashboard shows red frames that were acted on anyway.
3. **Protected (1:10–1:50).** Press Node B’s button → PROTECTED. Repeat the attacks: the brake light follows only the pedal, the speed panel stays smooth, the log fills with `BAD_TAG` and `STALE` in red.
4. **Handshake replay (1:50–2:15).** Select HS\_REPLAY on the dashboard. Node A replays a handshake and frames recorded in the previous session: key confirmation fails and every old frame is rejected, because the new session key is different.
5. **Fail-safe and rekey (2:15–2:40).** Unplug the CAN cable: after 200 ms the brake light starts to blink fast: fail-safe. Plug back in and press REKEY: a fresh handshake, a new session number, normal operation.
6. **Cost (2:40–3:30).** The handshake breakdown (X25519, encapsulate, decapsulate, HKDF, bus transfer) and per-frame AES-256-CMAC in hardware vs software, closing on the measured table from the test plan.

## Test plan and measurements

Correctness is proven on the PC first with published test vectors, then on the boards; every number in the write-up comes from the boards, none are estimated.

**Host unit tests (run on the PC, `tests/`)**

- ML-KEM-768 known-answer tests from the library’s official vectors, on host and on target.
- X25519 against RFC 7748 (sections 5.2 and 6.1) and the Wycheproof vectors, on host; RFC 7748 on target too. All-zero outputs are refused.
- HKDF-SHA-256 against the RFC 5869 SHA-256 test cases.
- AES-256-CMAC against the NIST SP 800-38B AES-256 examples, for `cmac_sw` and, on target, `cmac_hw`.
- Handshake (both state machines on the PC over a simulated bus): normal run; wrong static key of either kind → confirmation fails; any transcript byte changed → confirmation fails; low-order X25519 point → aborted; v1 HELLO → ignored; replayed HELLO + CT\_B → new key, old frames rejected; timeout and retry.
- ISO-TP: 2838-byte message in 46 frames, lost frame, out-of-order sequence number, flow-control wait.
- LMS: both RFC 8554 Appendix F test cases; signatures of the PC signer; every signature byte changed in turn; truncated signatures.
- Signer: refuses a missing, rolled-back or damaged state; never uses an index twice, also after a crash at any step.
- Key rotation (both nodes over a simulated bus, with simulated flash): both directions; forged, replayed, wrong-node and truncated certificate; lost messages; power loss at every flash step of either node.
- Firmware image: every byte of the manifest and its signature changed in turn; wrong node or hardware, lower security version, truncated image, one changed image byte, missing signature.
- Update and bootloader (with simulated flash): download, repeated and lost blocks, refused activation, trial that confirms, trial that does not, power loss at every flash step.
- `secoc_verify()` and freshness: valid frame, one flipped bit in each field, equal / older counter, `last + 4096`, `last + 4097`, rekey at the counter limit (tested with a lowered limit).

**On-target tests**

- 100 handshakes in a row: all confirm, both nodes derive identical keys (checked by confirmation, never by printing keys).
- 10-minute soak in NORMAL: zero rejects, zero fail-safe triggers.
- Each attack mode for 60 s in PROTECTED: 100 % of attack frames rejected, 0 legitimate frames rejected.
- Power-cycle either node 20 times: a new handshake each time, no frame from an older session accepted.
- 120 rekeys at random moments with traffic: 0 legitimate frames rejected. 100 restarts of Node B alone: none rejected except as `NO_SESSION` before the new session.
- Cable pull: fail-safe at 200 ms (scope or timestamped telemetry).
- Frames stop while Node B computes ML-KEM, 100 times: the fail-safe still comes at 200 ms.

- Key rotation of B, then of A, then 20 more: no legitimate frame lost. 50 resets of Node B at random points of a rotation: it always boots with a valid key set and gets back a session. 20 more while it writes the new key set.
- Forged, replayed and wrong-node certificates: all rejected by both nodes and counted.
- Update of B, then of A, then 10 more of each: no legitimate frame lost during a download. 30 resets at random points of a download, 20 during the activation: always a valid image and a session.
- An image that never confirms is replaced by the previous one without help.
- Forged, rollback and wrong-node images: all rejected and counted.

**Measurements to publish (fill from the boards)**

| Metric | Method | Hardware crypto | Software crypto |
| --- | --- | --- | --- |
| ML-KEM-768 encapsulate (ms) | DWT cycles / core clock |  |  |
| ML-KEM-768 decapsulate (ms) | DWT cycles / core clock |  |  |
| X25519 key pair (ms) | DWT cycles / core clock |  |  |
| X25519 shared secret (ms) | DWT cycles / core clock |  |  |
| HKDF + transcript hash (µs) | DWT cycles / core clock |  |  |
| Handshake bus transfer (ms) | Timestamps at first and last frame |  |  |
| Full handshake, power-up to CONFIRMED (ms) | GPIO toggles, logic analyser |  |  |
| Peak stack during handshake (KB) | Stack watermark |  |  |
| Flash used by PQC code (KB) | Linker map |  |  |
| Flash and static RAM used by all security code (KB) | Linker map |  |  |
| Highest secured frame rate without loss (frames/s) | Freshness counters |  |  |
| AES-256-CMAC sign per frame (µs) | DWT cycles / core clock |  |  |
| AES-256-CMAC verify per frame (µs) | DWT cycles / core clock |  |  |
| End-to-end latency, pedal read to brake light update (µs) | GPIO toggles, logic analyser |  |  |
| CPU load at 50 frames/s (%) | Idle-loop counter |  |  |
| Bus load at 50 frames/s (%) | Bit-time calculation, checked on analyser |  |  |
| Attack frames rejected (%) | Telemetry counters |  |  |

## Milestones, repo and risks

The build runs in eleven gated phases; each ends in a commit you make yourself after its exit check passes. Final upload to Elektor Labs is due 2027-02-14.

**Phases**

1. **Library decision.** mlkem-native v2.1.0 pinned and vendored unmodified. Exit: ML-KEM-768 KATs pass on the PC.
2. **Bring-up.** Both boards blink, print over virtual COM, and exchange plain CAN FD frames at 500 k / 2 M. Exit: 10 minutes with no bus errors.
3. **Crypto core on target.** ML-KEM-768, HKDF, AES-256-CMAC (hardware and software) pass their vectors on the C562. Exit: all KATs green; first timing numbers recorded.
4. **ISO-TP.** 1121-byte messages both ways over CAN FD. Exit: 1000 transfers without error.
5. **Handshake.** Provisioning, initiator/responder state machines, key confirmation, retries. Exit: 100 handshakes in a row confirm.
6. **Secured link and attacks.** SPEED\_CMD signing and verification, fail-safe, SPOOF, REPLAY, TAMPER, HS\_REPLAY, PROTECTED/UNPROTECTED. Exit: on-target attack tests pass.
7. **Dashboard and measurements.** Live page with handshake panel, CLI, full measurement table. Exit: every cell measured.
8. **Hybrid key agreement (protocol v2).** X25519 next to ML-KEM-768, new key page, all board tests again. Exit: all host and board tests pass.
9. **LMS-signed key rotation.** New static keys made on the chip, certified by the PC, two key page slots. Exit: all host and board tests pass, no legitimate frame lost during a rotation.
10. **LMS-signed firmware updates.** Bootloader, two slots by bank swap, trial boot, rollback protection, download over CAN FD and UART. Exit: all host and board tests pass, no legitimate frame lost during a download.
11. **Faster Keccak with XKCP.** Cortex-M assembly for Keccak behind mlkem-native's FIPS 202 backend interface, portable C as a build option. Exit: 5,000 random runs equal to portable C, all host and board tests pass on the XKCP build.

**Write-up and video** (owner-led). Elektor Labs page, block diagram, schematics, photos, code link, video. Exit: submitted.

**Repo layout**

```
securecan-pq/
├── CLAUDE.md
├── firmware/
│   ├── cubemx/          # CubeMX2 project, generated code
│   ├── app/             # main.c, node_a.c, node_b.c
│   ├── boot/            # bootloader
│   ├── lib/             # mlkem, x25519, kdf, handshake, isotp, secoc, cmac_hw, cmac_sw,
│   │                    # freshness, can_link, nvm, telemetry, cli, metrics, lms, rotate,
│   │                    # image, boot, update
│   └── third_party/     # ML-KEM and X25519 libraries, pinned versions
├── tests/               # host unit tests and KATs (CMake)
├── dashboard/           # Python server + static page
├── tools/               # provision.py (key pairs per node), lms_signer.py, rotate.py,
│                        # install.py (bootloader and first image), update.py
└── docs/                # spec, pinout.md, measurements.md, threat-model.md, images
```

**CLAUDE.md starter**

````markdown
# SecureCAN PQ – rules for Claude Code

Quantum-safe CAN FD between two STM32C5 ECUs: a hybrid X25519 + ML-KEM-768 handshake at every power-up
gives a fresh session key, then every frame carries an AES-256-CMAC tag and a freshness counter.
Contest entry for the Elektor x ST STM32Cube Innovation Challenge (deadline 2027-02-14).
Full specification: `docs/spec.md`. If this file and the spec disagree, stop and ask.

## Git and workflow (hard rules)

- Never run `git commit`, `git push`, `git add`, `git reset`, `git rebase`, `git stash` or any command
  that changes history or the index. Read-only git (`status`, `diff`, `log`, `show`) is fine.
  The owner tests and commits each milestone himself.
- Work one phase at a time (list below). Stop at the phase's exit check, report what was done,
  what to test on the bench, and which files changed. Do not start the next phase unasked.
- Do not add a dependency, tool or library without asking first.
- Never invent measurements, test results or expected values. Figures in `docs/measurements.md`
  come from the boards only. Leave a cell empty rather than estimate.

## Environment

- Windows PC. Firmware: STM32CubeMX2 + HAL2, built and flashed with STM32CubeIDE for VS Code
  (CMake + Ninja, arm-none-eabi-gcc). Host tests: WSL Ubuntu, gcc, CMake, Ninja.
- Dashboard: Python 3 on Windows (`pyserial`, `fastapi`, `uvicorn`).
- Hardware: 2x NUCLEO-C562RE (STM32C562RE, Cortex-M33, 144 MHz, 512 KB flash, 128 KB RAM).
  Node A = initiator / sensor / attacker. Node B = responder / actuator / enforcement point.
  The node role is a compile-time `NODE_ROLE`; both nodes share one code base.

## Board facts (from UM3615)

- FDCAN1: TX = PB9, RX = PB8. Transceiver mode pin PE2: drive LOW for normal (high-speed) mode,
  HIGH = standby. CAN FD connector CN18: pin 1 CANH, pin 2 CANL, pin 3 GND.
- 120 ohm termination R29 is enabled by jumper JP9 (fitted on both boards by the owner).
- Telemetry and CLI over the ST-LINK virtual COM port at 921600 baud.

## Repo layout

```
firmware/cubemx/       CubeMX2 project and generated code
firmware/app/          main.c, node_a.c, node_b.c
firmware/boot/         bootloader
firmware/lib/          mlkem, x25519, kdf, handshake, isotp, secoc, cmac_hw, cmac_sw, freshness,
                       can_link, nvm, telemetry, cli, metrics, lms, rotate, image, boot, update
firmware/third_party/  pinned external code (mlkem-native, XKCP, Monocypher), never modified
tests/                 host unit tests and known-answer tests (CMake, runs in WSL)
dashboard/             Python server + static page
tools/                 provision.py, lms_signer.py and other PC tools; third_party/ holds pyhsslms, never modified
docs/                  spec.md, pinout.md, measurements.md, threat-model.md, phase notes
```

## Generated code

- Never edit anything in firmware/cubemx/securecan_cmake/. To change pins, clocks or peripherals,
  edit firmware/cubemx/securecan.ioc2 (minimal diff, keep its project IDs), delete the generated
  folder and regenerate with CubeMX2. Our code lives only in firmware/app/, firmware/boot/ and firmware/lib/.
- firmware/CMakeLists.txt builds ST's generated sources with the pinned GCC 14.3.1; never use
  ST's generated CMake toolchain, which takes the compiler from PATH.

## Frozen design decisions (change only if the owner says so)

- Key agreement (protocol v2): mutually authenticated hybrid X25519 + ML-KEM-768 handshake, as in
  `docs/spec.md`: HELLO(nonce_A, X_A) -> CT_A(Encaps(ek_A), nonce_B, X_B) -> CT_B(Encaps(ek_B))
  -> CONFIRM_A / CONFIRM_B. nonce_A is 16 bytes, so that HELLO fits one CAN FD frame.
  K_session = HKDF-SHA-256(salt = nonce_A || nonce_B, IKM = ss_1 || ss_2 || ss_e || ss_s,
  info = "SecureCAN-PQ v2" || SHA-256(transcript)), 32 bytes. ss_e = X25519 of the ephemeral keys,
  ss_s = X25519 of the static keys. An all-zero X25519 output aborts. No fallback to v1.
  ss_s is computed once at boot and kept in RAM, as secret as the static private keys; wiped when the key
  page is replaced or fails its check. The next ephemeral pair is made in idle time and used once.
  Key confirmation = CMAC(K_session, role || transcript hash). No application frame before both confirm.
- Rekeying is make-before-break on both nodes: each keeps its session until a new handshake confirms.
  B also accepts the previous session until the first valid frame under the new one.
- REQUEST (type 6, 1 byte, on 0x701): B sends it every 1 s while it has no session; A answers with a
  handshake. A answers at most one per 2 s; the gap doubles on repeats, up to 32 s, and is reset after
  10 s without a REQUEST. REQUEST is not authenticated: a forged one can only cause extra rekeys.
- ML-KEM library: mlkem-native at a pinned release tag, ML-KEM-768 only, unmodified. Its arithmetic is
  the library's portable C. Its Keccak-f[1600] is XKCP's ARMv7-M assembly, also pinned and unmodified, behind the library's
  FIPS 202 backend interface; the glue is in firmware/lib/mlkem/m33/. `SECURECAN_XKCP_KECCAK=OFF` builds the library's
  portable Keccak instead. Never write or modify ML-KEM code yourself.
- X25519 library: Monocypher at a pinned release, unmodified. Never write or modify curve code yourself.
- Message authentication: AES-256-CMAC (NIST SP 800-38B), built on the hardware AES block,
  tag truncated to the leftmost 64 bits, compared in constant time. A software CMAC with the
  same API exists for tests and the HW-vs-SW benchmark.
- MAC input: CAN ID (4 B) || Data ID (2 B) || payload || freshness (4 B).
- Freshness: 32-bit counter, restarts at 0 for every new session key, sent in full.
  Accept only if last < counter <= last + 4096. Rekey before the counter reaches 2^31.
- CAN FD: 500 kbit/s nominal, 2 Mbit/s data phase, bit-rate switching on.
- Frames: 0x100 SPEED_CMD (Data ID 0x0001), 16 bytes = payload 4 | freshness 4 | tag 8, every 20 ms.
  0x700 = everything A sends, 0x701 = everything B sends (ISO-TP, ISO 15765-2 normal addressing,
  64-byte CAN FD frames; each node's flow control goes on its own ID). One sender per ID.
  Byte order little-endian.
- Node B fail-safe: no valid SPEED_CMD for 200 ms, or no confirmed session -> speed 0,
  brake applied, LD1 blinks fast. LD1 is the brake light: solid on = valid brake command, else off.
- Node A's user button is the brake pedal (held = brake bit set). Attack modes only by `MODE`, from the
  dashboard. Node B's button toggles PROTECTED / UNPROTECTED. No servo and no potentiometer.
- Keys: each node stores its own ML-KEM decapsulation key and static X25519 private key, and its peer's
  two public keys, in a flash page (layout version 3, two slots in each bank; older layouts are refused), first written by
  `tools/provision.py` over the CLI `PROV` command, to both boards together.
- Key rotation: a node makes its new static keys on the chip; only the public keys leave it. They count only with
  a certificate signed with LMS (HSS L=1, LMS_SHA256_M32_H15, LMOTS_SHA256_N32_W8) over "SecureCAN-PQ cert v1" ||
  node || version || ek || S, with a version higher than the stored one. Commit only after CONFIRM with the new
  keys; erase the old slot only after the peer's SETTLED. Any failure keeps the old keys.
- Trust anchors: two LMS public keys, for key certificates in a flash page of its own, for firmware in the
  bootloader's pages. Written only through the ST-LINK. Never add firmware code that writes these pages.
- Firmware update: two slots by bank swap, the same bootloader in both banks. Manifest = "SecureCAN-PQ fw v1" ||
  node || format || hardware || version || security version || size || SHA-256, LMS-signed (H15/W8, own key). The
  running image is never written. Activation only with node A's brake pressed. A new image gets one trial start;
  it confirms itself after a handshake, else the previous one comes back. No image below the stored security version,
  which is raised only after the confirmation, and in both banks.
- LMS signer: marks an index as used on disk before it signs. Never copy, restore or edit keys/lms_cert or
  keys/lms_firmware by hand.

## Security coding rules

- Never print, log, send in telemetry or write to any file a key, shared secret, session key or
  CMAC subkey. Tests check them by comparison, never by printing.
- Never commit key material: generated keys go in `keys/`, which is in `.gitignore`.
- Zeroize secrets on the stack after use with a zeroize function the compiler cannot optimise away.
- Constant-time comparison for every tag and confirmation check.
- Random numbers only from the hardware TRNG on target; on host tests use a clearly named
  deterministic test RNG that can never be linked into firmware.
- Expected values in tests come from official vectors (FIPS 203 / library KATs, RFC 5869,
  RFC 7748, RFC 8554, Wycheproof, NIST SP 800-38B), never from running the code under test.

## C coding rules

- C11, `-Wall -Wextra -Werror`, fixed-width integer types, no dynamic allocation, no recursion.
- Everything in `firmware/lib/` must build and pass its tests both on the host and for the target.
- Keep ISR work minimal: ISRs queue frames, the main loop verifies them.
- Measure timing with the DWT cycle counter. Track peak stack with a stack watermark.

## Phases and exit checks

1. Library: mlkem-native pinned, host KATs pass, target stack/size report. Exit: KATs green.
2. Bring-up: blink, VCP print, FDCAN loopback, then two-board exchange. Exit: 10 min, no bus errors.
3. Crypto on target: ML-KEM, HKDF, AES-256-CMAC (HW and SW) pass vectors on the C562. Exit: all green.
4. ISO-TP: 1121-byte messages both ways. Exit: 1000 transfers without error.
5. Handshake: provisioning, state machines, confirmation, retries. Exit: 100 handshakes confirm.
6. Secured link and attacks: SPEED_CMD, fail-safe, SPOOF, REPLAY, TAMPER, HS_REPLAY,
   PROTECTED/UNPROTECTED. Exit: on-target attack tests pass.
7. Dashboard and measurements. Exit: every cell in docs/measurements.md measured.
8. Hybrid key agreement (protocol v2). Exit: all host and board tests pass.
9. LMS-signed key rotation. Exit: all host and board tests pass, no legitimate frame lost.
10. LMS-signed firmware updates. Exit: all host and board tests pass, no legitimate frame lost in a download.
11. Faster Keccak with XKCP. Exit: 5,000 random runs equal to portable C, all host and board tests pass on the XKCP build.

Write-up and video: owner-led.
````

**Risks**

| Risk | Effect | Mitigation |
| --- | --- | --- |
| ST’s PQC library may not support STM32C5 yet | Library swap | Closed: mlkem-native chosen in Phase 1 |
| 128 KB RAM on the C562 | Stack overflow during ML-KEM | Low: static call-graph analysis of mlkem-native for Cortex-M33 gives 22.6 KB worst-case stack (decapsulation) and about 9 KB of code; whole-firmware estimate about 36 KB of 128 KB. Confirm with a stack watermark in Phase 3 |
| HAL2 / CubeMX2 are new and thinly documented | Slow bring-up | Start from ST’s NUCLEO-C562RE FDCAN example; note rough edges in the write-up |
| No native CMAC mode in the AES block | Extra work | Build CMAC on hardware ECB/CBC; the software version is needed anyway |
| ISO-TP edge cases | Flaky handshakes | Host-side tests with a simulated bus before touching hardware |
| Implementation not side-channel hardened or certified | Over-claiming | State it plainly in the write-up’s limitations |
| Attacker on the same board as the sender looks weak to judges | Lower innovation score | Frame it as a rogue device; optional third C562RE as a dedicated attacker |
| Close to day-job domain (automotive security) | Employer policy question | Generic, public standards (FIPS 203, SecOC concepts), own hardware and time; check Valeo’s side-project rules before publishing |
