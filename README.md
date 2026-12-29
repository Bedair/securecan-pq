# SecureCAN PQ

![SecureCAN Post-Quantum: two NUCLEO-C562RE boards joined by a CAN FD cable](docs/media/00%20Cover%20alt.jpg)

SecureCAN PQ protects a CAN FD vehicle network against spoofed, replayed and tampered messages, and makes its key exchange ready for the post-quantum era. At every power-up, two STM32C5 ECUs agree a fresh 256-bit session key with a **hybrid of ML-KEM-768 (FIPS 203) and X25519 (RFC 7748)** over the bus; it stays secret if either of the two is broken. Every frame after that carries a hardware **AES-256-CMAC** tag and a freshness counter. Long-term keys and firmware can be replaced while the link runs, and count only with a quantum-safe **LMS** signature (RFC 8554). All of it runs on a low-cost Cortex-M33 microcontroller, with no external security chip.

**[Demo video](https://youtu.be/8y5CFlSk0l4)** · **[YouTube Short](https://youtube.com/shorts/7KFzS88DtlY)** · **[Elektor Labs page](https://www.elektormagazine.com/labs/securecan-pq-quantum-safe-authenticated-can-fd-on-the-stm32c5)** · **[Build it yourself](#build-it-yourself)**

**Versions:** **v2** (branch `main`): hybrid key agreement, key rotation, firmware updates · [**v1.0-submission**](https://github.com/Bedair/securecan-pq/tree/v1.0-submission) (tag): ML-KEM-768 only

> Entry for the **STM32Cube Innovation Challenge** (Elektor × STMicroelectronics).

## At a glance

- **69.4 ms per rekey:** from the `REKEY` command to a confirmed new session while the nodes are running (median of 100).
- **99 ms from program start** to the first confirmed session after a reset. It is longer because the node also starts up and makes its first X25519 keys. The bootloader's signature check, about 30 ms, comes before that.
- **5.7 µs to sign and 7.2 µs to verify a frame** with the hardware AES: under 1 % CPU load and 0.74 % bus load at 50 frames/s.
- **2,260 of 2,260 attack frames rejected** with protection on, and no legitimate frame lost. Fail-safe at most 200.002 ms after the last valid frame.
- **Updates without stopping:** key rotation in 344 ms and an 81 KB firmware download in 3.0 s, both LMS-signed and without losing a legitimate frame.

---

## Contents

- [The demo](#the-demo)
- [Why this matters](#why-this-matters)
- [Highlights](#highlights)
- [Architecture](#architecture)
- [How the STM32C5 is used](#how-the-stm32c5-is-used)
- [Protocol](#protocol)
- [Security design and threat model](#security-design-and-threat-model)
- [Results](#results)
- [Attacks with and without protection](#attacks-with-and-without-protection)
- [Memory, CPU and bus load](#memory-cpu-and-bus-load)
- [Recovering from an interrupted update](#recovering-from-an-interrupted-update)
- [Why this fits on a real ECU](#why-this-fits-on-a-real-ecu)
- [Build it yourself](#build-it-yourself)
- [Demo walkthrough](#demo-walkthrough)
- [Reproduce the results](#reproduce-the-results)
- [Testing](#testing)
- [Troubleshooting](#troubleshooting)
- [FAQ](#faq)
- [Repository layout](#repository-layout)
- [Documentation map](#documentation-map)
- [Security limitations](#security-limitations)
- [Limitations](#limitations)
- [Roadmap](#roadmap)
- [Licence and acknowledgements](#licence-and-acknowledgements)

---

## The demo

<p align="center"><img src="docs/media/brake-demo.gif" width="320" alt="Pressing the button on node A lights the brake light on node B"></p>

![The dashboard with the brake pressed: both nodes online, session confirmed, no frame rejected](docs/media/dashboard-live.png)

Two NUCLEO-C562RE boards form a tiny vehicle network:

| Node | Role | Physical I/O |
| --- | --- | --- |
| **Node A** | Sensor ECU, handshake initiator, and (for the demo) rogue device | User button = **brake pedal** |
| **Node B** | Actuator ECU, handshake responder, enforcement point | LED LD1 = **brake light** |

- **Protection OFF:** a forged frame switches the brake light on while nobody touches the pedal.
- **Protection ON:** the same attack leaves the light off, and the dashboard log turns red.

Four attacks can be launched from the dashboard:

| Attack | What node A injects |
| --- | --- |
| `SPOOF` | A forged frame tagged with a wrong key |
| `REPLAY` | A previously recorded valid frame, sent again |
| `TAMPER` | A valid frame with the brake bit flipped, original tag kept |
| `HS_REPLAY` | A recorded handshake and old frames from a previous session |

Attack frames are injected at 10 Hz on the same CAN ID as the real traffic, which keeps flowing, so the receiver can't filter them by ID. It has to rely on cryptography. Every step to try: [Demo walkthrough](#demo-walkthrough).

---

## Why this matters

- **CAN has no authentication.** Any node can send any ID, and every receiver trusts it. A device on the diagnostic port or one compromised ECU can send a "brake" or "accelerate" command that looks exactly like the real one. Regulations such as **UNECE R155** require manufacturers to manage this risk, and **AUTOSAR SecOC** answers it with a MAC and a freshness value on each frame.
- **SecOC needs a shared key, and today's key exchange won't last.** ECDH and RSA would be broken by a large quantum computer. A car built in 2027 stays on the road for well over a decade, so its key exchange must outlive today's public-key algorithms.
- **Post-quantum algorithms are young.** ML-KEM has been studied for far fewer years than elliptic curves. For the transition period, BSI and ANSSI recommend combining both, so that a new attack on one of them is not enough.
- **The hard part is fitting post-quantum crypto into CAN.** ML-KEM keys and ciphertexts are over 1 KB, while a CAN FD frame holds 64 bytes, and the target is an entry-level MCU. SecureCAN PQ shows this works, and measures exactly what it costs.

---

## Highlights

- **Hybrid key agreement:** mutually authenticated ML-KEM-768 + X25519 handshake, 42 CAN FD frames, about 99 ms from program start to a confirmed session.
- **SecOC-style frame protection:** AES-256-CMAC (64-bit tag) on the STM32C5's hardware AES, with a 32-bit freshness counter.
- **Make before break:** both nodes keep the current session until a new one is confirmed, so a disturbed rekey never drops the link. After a node B restart, node A holds its next frame until both confirmations are done, so no legitimate frame is rejected at the switch.
- **Deterministic fail-safe:** node B goes to a safe state 200 ms after the last valid frame, enforced by a hardware timer interrupt, independent of the crypto.
- **Almost free at runtime:** under 1 % CPU and under 1 % bus load at 50 frames/s.
- **Tested hard:** official known-answer vectors on host and target, sanitizers, simulated-bus tests, fault injection, and automated attack runs on the boards.
- **LMS-signed key rotation:** new static keys made on the chip, certified with a hash-based signature and stored in two checksummed slots, in about 0.35 s and without losing a frame.
- **LMS-signed firmware updates:** two slots by flash bank swap, UDS-style download through node A, activation only with the brake pressed, trial boot with automatic rollback, and protection against old images.
- **Faster Keccak:** XKCP's ARMv7-M assembly behind mlkem-native's backend interface makes ML-KEM about 1.35 times as fast as portable C, with equal results in 5,000 random runs.
- **Live dashboard:** handshake steps, every frame in green or red with the rejection reason, counters, timing and attack controls.

---

## Architecture

```mermaid
flowchart LR
    subgraph A["Node A · sensor ECU (NUCLEO-C562RE)"]
        A1["Brake pedal<br/>(user button B1)"] --> A2["X25519 + ML-KEM-768<br/>handshake (initiator)"]
        A2 --> A3["AES-256-CMAC sign<br/>+ freshness counter"]
        A3 --> A4["FDCAN TX<br/>0x100, 0x700"]
    end
    subgraph B["Node B · actuator ECU (NUCLEO-C562RE)"]
        B1["FDCAN RX<br/>ring buffer"] --> B2["X25519 + ML-KEM-768<br/>handshake (responder)"]
        B2 --> B3["Verify tag<br/>+ freshness"]
        B3 --> B4["Brake light LD1<br/>TIM2 fail-safe"]
    end
    A4 == "CAN FD 500 kbit/s / 2 Mbit/s" ==> B1
    A -. "USB VCP 921600" .-> PC["PC dashboard<br/>(FastAPI + WebSocket)"]
    B -. "USB VCP 921600" .-> PC
```

Security is **end to end**, as in AUTOSAR SecOC: the receiving ECU checks every frame itself, so no gateway is needed. Both nodes are built from **one code base**; a compile-time `NODE_ROLE` selects A or B.

---

## How the STM32C5 is used

| STM32C5 resource | Used for | Measured on the board |
| --- | --- | --- |
| AES accelerator (256-bit keys) | AES-256-CMAC on every frame, built on hardware AES-ECB (HAL2 has no CMAC mode) | 5.7 µs sign, 7.2 µs verify per 16-byte frame |
| HASH / HMAC block | SHA-256 transcript hash, HKDF-SHA-256 session-key derivation, LMS signature check | 0.12 ms per handshake; LMS check 21 ms (software: 158 ms); a whole firmware image 3.1 ms |
| True RNG | Handshake nonces, ephemeral X25519 keys, ML-KEM randomness and new static keys; retry and clean abort on any RNG fault | Fault path tested by stopping the RNG clock |
| Cortex-M33 @ 144 MHz | ML-KEM-768 (mlkem-native, Keccak in assembly from XKCP) and X25519 (Monocypher, portable C) | Encaps 7.7 ms, decaps 8.8 ms, X25519 10.3 ms |
| 128 KB RAM / 512 KB flash | Whole stack including ML-KEM, key rotation and updates; two flash banks for A/B images | Peak stack 22.9 KB (23,400 B); security code 54.4 KB flash, 27.7 KB static RAM; bootloader 11.6 KB |
| FDCAN + onboard transceiver | 64-byte frames with bit-rate switching; ISO-TP for handshake messages, certificates and firmware | 1153-byte message in 6.7 ms, 2838 bytes in 16.2 ms |
| TIM2 | 200 ms fail-safe, independent of the main loop | Worst case 200.002 ms |
| DWT cycle counter | Cycle-accurate timing of every crypto step | All figures in this README |

**STM32Cube ecosystem:** configured in **STM32CubeMX2**, using the **HAL2** drivers, built with CMake and the **Arm GCC 14.3.1 of STM32CubeIDE**, debugged with **STM32CubeIDE for VS Code**, flashed with **STM32CubeProgrammer**. The FDCAN kernel clock comes directly from the board's 24 MHz crystal, for exact bit timing.

---

## Protocol

### CAN IDs

Each ID has exactly one sender (ISO 15765-2 normal addressing).

| CAN ID | Sender | Content |
| --- | --- | --- |
| `0x100` | A | `SPEED_CMD`, secured application frame, every 20 ms |
| `0x700` | A | Handshake, key rotation and firmware update messages, and A's ISO-TP flow control |
| `0x701` | B | Handshake, key rotation and firmware update messages, B's ISO-TP flow control, and `REQUEST` |

Bus: 500 kbit/s nominal, 2 Mbit/s data phase, bit-rate switching on.

### Handshake (every power-up, and on `REKEY`)

Each node is provisioned once with its **own private keys** (ML-KEM-768 decapsulation key, static X25519 key `s`) and its **peer's public keys** (ML-KEM-768 encapsulation key, static X25519 key `S`). Ephemeral X25519 keys `x`/`X` are new in every handshake.

```mermaid
sequenceDiagram
    participant A as Node A (initiator)
    participant B as Node B (responder)
    Note over A,B: at boot: ss_s = X25519(own static private key, peer's static public key)
    Note over A: ephemeral x_A, X_A
    A->>B: HELLO (nonce_A 16 B, X_A 32 B)
    Note over B: ephemeral x_B, X_B<br/>ss_e = X25519(x_B, X_A)<br/>ct_A, ss_1 = Encaps(ek_A)
    B->>A: CT_A (ct_A 1088 B, nonce_B 32 B, X_B 32 B)
    Note over A: ss_e = X25519(x_A, X_B)<br/>ss_1 = Decaps(ct_A)<br/>ct_B, ss_2 = Encaps(ek_B)
    A->>B: CT_B (ct_B 1088 B)
    Note over B: ss_2 = Decaps(ct_B)
    Note over A,B: K = HKDF-SHA-256(salt = nonce_A‖nonce_B,<br/>IKM = ss_1‖ss_2‖ss_e‖ss_s,<br/>info = "SecureCAN-PQ v2"‖SHA-256(transcript))
    A->>B: CONFIRM_A = CMAC(K, role‖transcript hash)
    B->>A: CONFIRM_B = CMAC(K, role‖transcript hash)
    Note over A,B: Application traffic starts only after both confirmations verify
```

- Only B can open `ct_B` and only A can open `ct_A`, and only the two nodes can compute `ss_s`. The key needs all four secrets, so **each side authenticates the other**, with both algorithms.
- **Hybrid:** whoever breaks only ML-KEM-768 still lacks `ss_e` and `ss_s`; whoever breaks only X25519 still lacks `ss_1` and `ss_2`.
- An **all-zero X25519 output** (RFC 7748, section 6.1) ends the handshake. There is **no fallback** to the ML-KEM-only protocol v1.
- **Work done ahead:** `ss_s` is computed once at boot, and the next ephemeral key pair in idle time. Each pair is used once. This cut a rekey from 125 to 82 ms; faster Keccak later brought it to 69 ms.
- Fresh randomness on both sides makes **every session key new**, so a replayed handshake can't recreate an old key.
- Large messages travel as **ISO-TP** over 64-byte CAN FD frames (the longest in the handshake, 1153 bytes, takes 19 data frames plus flow control).
- If node B restarts alone, it sends a one-byte `REQUEST` every second until node A starts a new handshake. Node A answers at most one `REQUEST` every 2 s.

### Key rotation

![Key rotation in five steps](docs/media/05%20Key%20rotation.png)

```mermaid
sequenceDiagram
    participant PC as PC (LMS signer)
    participant A as Node A
    participant B as Node B
    PC->>A: ROTATE B, version
    A->>B: ROTATE
    Note over B: new ML-KEM-768 and X25519 keys<br/>private keys stay in RAM, pending
    B->>A: KEYS (public only)
    A->>PC: public keys
    Note over PC: marks the one-time key as used on disk,<br/>then signs node, version and keys with LMS
    PC->>A: certificate (2837 B)
    A->>B: certificate
    Note over A,B: check: node, version higher than the stored one, LMS signature
    Note over A,B: handshake with the new keys
    Note over A,B: after CONFIRM: write the free slot, mark it valid
    A->>B: SETTLED
    B->>A: SETTLED
    Note over A,B: erase the old slot
```

- `SPEED_CMD` keeps flowing under the old session until the new one is confirmed. The LMS check runs in short slices.
- On **any failure** both nodes keep the old keys and wipe the new ones. Each slot has a version and a checksum, and the nodes always hold at least one key set in common, so an interruption at any moment leaves them a common key set. Tested on the boards with restarts, supply on.
- The **trust anchor**, an LMS public key (`LMS_SHA256_M32_H15`, `LMOTS_SHA256_N32_W8`), has its own flash page. Only the ST-LINK can write it, never CAN or UART.
- Details: [`docs/phase9.md`](docs/phase9.md).

### Firmware update

![Firmware update in five steps](docs/media/06%20Firmware%20update.png)

```mermaid
sequenceDiagram
    participant PC as PC (LMS signer)
    participant A as Node A (gateway)
    participant B as Node B
    PC->>A: 0x34 manifest + LMS signature
    A->>B: 0x34
    Note over B: check: node, hardware, security version,<br/>version, LMS signature. Only then erase the free slot
    loop every 2 KB
        PC->>A: 0x36 block
        A->>B: 0x36 block
        Note over B: write the free slot
    end
    PC->>A: 0x37
    A->>B: 0x37
    Note over B: SHA-256 over the whole image in flash
    PC->>A: 0x31 activate
    Note over A,B: both: only with the brake pressed
    A->>B: 0x31
    Note over B: reset, bootloader checks the image, swaps the flash banks,<br/>starts it as a trial
    A->>B: handshake
    Note over B: session confirmed: the image marks itself confirmed.<br/>Any reset before that brings the previous image back
```

- `SPEED_CMD` keeps flowing during the download. The **running image is never touched**. Node A updates itself the same way.
- **Rollback protection:** a node never again accepts or starts an image below the highest security version it has confirmed.
- Every message on CAN also carries a counter and a CMAC, so that a stranger on the bus can't erase the free slot.
- The **bootloader** and its trust anchor, a second LMS key only for firmware, can be written through the ST-LINK only.
- Details: [`docs/phase10.md`](docs/phase10.md).

### Secured application frame (`SPEED_CMD`, 16 bytes, little-endian)

| Bytes | Field | Notes |
| --- | --- | --- |
| 0–3 | Payload | `uint16` speed, `uint8` flags (bit 0 = brake), `uint8` reserved |
| 4–7 | Freshness counter | `uint32`, sent in full, restarts at 0 for each new session key |
| 8–15 | Tag | Leftmost 64 bits of AES-256-CMAC |

- **MAC input:** `CAN ID (4 B) ‖ Data ID (2 B) ‖ payload ‖ freshness (4 B)`. The Data ID isn't transmitted; both nodes derive it from the CAN ID.
- **Acceptance rule:** `last < counter ≤ last + 4096`; the node rekeys before the counter reaches 2³¹.
- **Why CMAC, not GMAC:** CMAC is what AUTOSAR SecOC uses, and unlike GMAC it doesn't fail catastrophically if a value is ever repeated.

---

## Security design and threat model

| Attacker can | Defence | Demonstrated by |
| --- | --- | --- |
| Inject a forged frame without the key | CMAC tag check | `SPOOF` |
| Record a valid frame and send it later | Freshness counter | `REPLAY` |
| Change bits in a valid frame | Tag covers ID, Data ID, payload and counter | `TAMPER` |
| Replay an old handshake and old frames | Fresh randomness gives a new key; confirmation fails | `HS_REPLAY` |
| Impersonate a node in the handshake | Only the holder of the provisioned private keys can derive the key | Host tests |
| Recover a long-term key with a future quantum computer | The key also needs the two ML-KEM-768 secrets | Design |
| Break ML-KEM-768 with a new attack | The key also needs the two X25519 secrets | Design |
| Send a low-order X25519 point, or an old v1 `HELLO` | All-zero outputs abort; v1 messages are ignored | Host tests |
| Give a node false keys for its peer | LMS-signed certificates | `Forged` button |
| Send an old key certificate again | The version must be higher than the stored one | `Replayed` button |
| Send a genuine certificate of another node | The node ID is signed | `Wrong node` button |
| Interrupt a key rotation | Two key slots with checksums, old one erased last | 70 restarts at random points and during the flash write, supply on |
| Send a forged or changed firmware image | LMS signature over the manifest, SHA-256 over the image, checked before activation and at every start | `Forged` button |
| Send an old, genuine image with a known weakness | Security version, never below the stored one | `Rollback` button |
| Send the other node's image | Node and hardware ID are signed | `Wrong node` button |
| Activate an update while driving | Brake pressed, checked by both nodes | Board test |
| Interrupt an update, or send an image that does not work | Free slot only; one trial start | 50 restarts at random times, supply on, and test images that never confirm |
| Forge a `REQUEST` | Rate-limited; the running session stays valid | Host tests (accepted limitation) |
| Send frames with a far-future counter | Acceptance window (max +4096) | Host tests |

**Coding rules enforced in the code base:** keys, shared secrets and session keys are never printed, logged or sent in telemetry; secrets are zeroized after use; every tag and confirmation is compared in constant time; target randomness comes only from the hardware TRNG; test RNGs can't be linked into firmware.

**Out of scope:** bus flooding and other denial of service, physical key extraction from a captured board, a compromised node that holds the keys, and side-channel attacks.

---

## Results

![Results: attack frames acted on with protection off and on, legitimate frames lost, session, verify and restart figures](docs/media/07%20Results%20summary.png)

All figures were measured on the boards at 144 MHz with the DWT cycle counter (medians of 100 runs unless stated).

### Attack tests (60 s per attack mode)

| Result | Protection ON | Protection OFF |
| --- | --- | --- |
| Attack frames acted on | **0 of 2,260** | 2,260 of 2,260 |
| False braking from `SPOOF` and `TAMPER` | **0** | 1,200 of 1,200 frames |
| Replayed handshakes accepted | **0 of 46** | 0 of 46: the handshake is always enforced |
| Legitimate frames lost or rejected | **0 of 15,125** | 0 of 15,126 |

### Key agreement

| Measurement | Result |
| --- | --- |
| `REKEY` to confirmed session | **69.4 ms** median, 70.2 ms max, 100 of 100 at the first try |
| Program start to confirmed session | 99 ms, plus about 30 ms for the bootloader |
| Node B restart to secured link again | 112 ms, 0 legitimate frames rejected as bad or lost in 100 restarts |
| X25519 / ML-KEM / ISO-TP transfers / HKDF, both nodes together | 20.6 ms / 33.0 ms / 14.0 ms / 0.24 ms |
| CAN FD frames per handshake | 42 |

**What the faster Keccak brings:**

| | Portable C | Keccak from XKCP |
| --- | ---: | ---: |
| ML-KEM-768 key generation / encapsulate / decapsulate, median | 10.1 / 10.5 / 11.8 ms | **7.6 / 7.7 / 8.8 ms** |
| `REKEY` to confirmed session, median | 81.2 ms | **69.4 ms** |
| Highest tested rate without loss, a rekey every 0.5 s | 2,750 frames/s | **3,250 frames/s** |
| Program in flash, node B | 72.1 KB (73,856 B) | 80.8 KB (82,720 B) |

`-DSECURECAN_XKCP_KECCAK=OFF` (preset `portable`) builds the portable C. Details: [`docs/phase11.md`](docs/phase11.md).

**What the hybrid costs, compared with ML-KEM-768 alone (protocol v1), on the same boards, measured before key rotation was added:**

| | v1 | v2 | Difference |
| --- | ---: | ---: | ---: |
| `REKEY` to confirmed session, median | 61.0 ms | 82.1 ms | +21.1 ms |
| Highest tested rate without loss, a rekey every 0.5 s | 2,000 frames/s | 2,500 frames/s | higher |
| CAN FD frames per handshake | 41 | 42 | +1 |
| Security code in flash, node B | 23.3 KB | 29.6 KB | +6.3 KB |
| Static RAM for security, node B | 9.3 KB | 9.6 KB | +0.4 KB |
| Static RAM, whole program, node B | 15.4 KB | 17.4 KB | +2.0 KB, 1.6 KB of it the receive ring |
| Peak stack | 22,152 bytes | 22,232 bytes | +80 bytes |

It is paid at power-up and at each rekey. Protecting a frame costs the same as in v1.

### Key rotation

| Measurement | Result |
| --- | --- |
| Whole rotation, from the PC's order to both nodes settled | 344 ms median, 344 ms max of 3 |
| LMS signature check on the node, HASH block / software | **21.3 ms** / 158.1 ms |
| New ML-KEM-768 and X25519 key pairs on the chip | 18.6 ms |
| Legitimate frames lost or rejected during 22 rotations | **0** |
| Forged, replayed and wrong-node certificates accepted | **0 of 9** on both nodes |
| Restarts of node B at random points of a rotation, back with valid keys and a session | **50 of 50** |
| ... while it was writing the new keys to flash | **20 of 20**, 18 of them with the write cut off |

It adds 8.6 KB of security code and 12 KB of static RAM to each node. (Measured with the smaller H10 anchor of Phase 9; the H15 anchor in use now gives the same 344 ms.)

### Firmware update

| Measurement | Result |
| --- | --- |
| Download of the real image to node B, 81 KB over CAN FD | **3.0 s** |
| Activation to a confirmed session with the new image, node B / node A | **252 / 258 ms** median |
| Legitimate frames lost during 26 downloads, 4 of them with this build | **0** |
| Bootloader check at every start: LMS signature and SHA-256 of the image | 28 to 30 ms |
| Restarts at random points of a download / of an activation, back with a valid image and a session | **30 of 30 / 20 of 20** |
| Image that never confirms itself | Replaced by the previous one after 40 s |
| Forged, rollback and wrong-node images accepted | **0 of 9** on both nodes |

It adds 7.5 KB of security code and 6.1 KB of static RAM to each node, and a bootloader of 11.6 KB.

### Cost of protection at 50 frames/s

| Measurement | Hardware crypto | Software crypto |
| --- | --- | --- |
| CMAC sign / verify per frame | **5.7 / 7.2 µs** | 13.8 / 15.6 µs |
| CPU load, node A / node B | **0.29 / 0.71 %** | 0.34 / 0.75 % |
| Highest secured frame rate without loss | 6,762 frames/s | 6,778 frames/s |

- **Bus load:** 0.74 % measured (0.70 % calculated). The bus, not the crypto, limits the frame rate.
- **Fail-safe:** worst case 200.002 ms over 100 random bus stops, 20 of them while node B computed a handshake.
- **Robustness:** 10 minutes of traffic (30,051 frames) with zero bus errors; 2,400 ISO-TP transfers of 2,838 bytes without error; 4,120 crypto checks passed on the board.
- **Static vs measured stack:** static call-graph analysis predicted 21,664 bytes for ML-KEM decapsulation before any hardware arrived; the board then measured 21,728.

Full tables: [`docs/measurements.md`](docs/measurements.md). How to repeat them: [Reproduce the results](#reproduce-the-results).

---

## Attacks with and without protection

![Attack frames node B acted on, per attack, unprotected and protected](docs/media/17%20Attacks%20protected%20vs%20unprotected.png)

Same boards, same attacks, 60 s each, once with the protection off and once with it on. The genuine 50 frames per second kept flowing.

| Attack | Sent in each mode | Obeyed, unprotected | Obeyed, protected | Refused as |
| --- | ---: | ---: | ---: | --- |
| **Spoofing:** command signed with a wrong key | 600 | 600 | **0** | `BAD_TAG` |
| **Replay:** genuine command, recorded and sent again | 600 | 600 | **0** | `STALE` |
| **Tampering:** genuine command with a changed payload | 600 | 600 | **0** | `BAD_TAG` |
| **Old-session replay:** frames of the previous session | 460 | 460 | **0** | `BAD_TAG` |
| **All attack frames** | **2,260** | **2,260** | **0** | |
| **Handshake replay:** complete recorded handshakes | 46 | 0 | **0** | `BAD_CONFIRM` |

- **Genuine frames lost with protection on: 0 of 15,125.**
- **Over all 22 logged runs** since the attacks were first built, with protection on: 30,690 attack frames and 621 replayed handshakes, none accepted.
- **Unprotected** means that node B still checks and reports each frame, but obeys it anyway. Replayed handshakes are refused in both modes, because the handshake is always enforced.
- **The attacker is code inside node A,** not a separate device on the bus.

---

## Memory, CPU and bus load

![Flash and static RAM per security function on node B](docs/media/18%20Memory%20breakdown.png)

Node B, final build, from the linker map. 1 KB = 1,024 bytes; percentages are of 512 KB flash and 128 KB SRAM.

| Security function | Flash | Static RAM |
| --- | ---: | ---: |
| Key exchange: ML-KEM-768 with Keccak, X25519 | 25,170 B (24.6 KB) | 0 |
| Handshake, ISO-TP, key rotation, key storage | 14,312 B (14.0 KB) | 21,825 B (21.3 KB) |
| Frame protection: AES-CMAC, freshness, TRNG | 6,883 B (6.7 KB) | 753 B (0.7 KB) |
| Firmware update and flash driver | 5,657 B (5.5 KB) | 5,733 B (5.6 KB) |
| LMS signature check, SHA-256 / HKDF | 3,676 B (3.6 KB) | 68 B (0.1 KB) |
| **All security code** | **55,698 B (54.4 KB, 10.6 %)** | **28,379 B (27.7 KB, 21.7 %)** |

Frame protection includes 2,504 B of software CMAC, which only the benchmark needs.

| Total | Node B | Share of the chip |
| --- | ---: | ---: |
| Whole program in flash | 82,720 B (80.8 KB) | 15.8 % |
| Bootloader, one copy in each of the two banks | 11,872 B (11.6 KB) | 2.3 % each |
| Static RAM of the whole program | 36,416 B (35.6 KB) | 27.8 % |
| Peak stack measured, of 40,960 B reserved | 23,400 B (22.9 KB) | 17.9 % |
| Heap | Not used: no dynamic allocation | – |

| At 50 frames/s | Hardware AES | Software AES |
| --- | ---: | ---: |
| Sign a frame, median | 5.74 µs | 13.81 µs |
| Verify a frame, median | 7.18 µs | 15.56 µs |
| Mean CPU load, node A / node B | 0.29 / 0.71 % | 0.34 / 0.75 % |

**Bus load at 50 frames/s:** 0.70 % calculated from the frame length, 0.74 % from the real frame time on a full bus (147.8 µs per frame).

**Not measured:**

- Bus load during a rekey, a key rotation or a download, or as a peak, and bus load on an analyser
- Time from the pedal to the brake light, end to end
- Time from power-up to a session including the rise of the supply
- Power consumption

---

## Recovering from an interrupted update

![The five steps of an update, and what happens after a failure](docs/media/19%20Update%20recovery.png)

1. **Download** into the inactive flash bank. The old image keeps running and is never overwritten.
2. **Check** node, hardware, security version and LMS signature before anything is erased, and the SHA-256 of the whole image at the end.
3. **Activate** only at standstill, with the brake pressed.
4. **Trial boot:** the bootloader checks the image again and starts it once. It must get a secure session within 40 s.
5. **Confirmed:** the new image stays, and its security version is stored in both banks.

Until step 3 a failure or restart leaves the old image running. From the activation on, a restart ends with either the new or the previous image, and always with one that passed its checks.

**Tested on the boards.** The failure cases ran on an **earlier build of 2026-12-27**, not on the final one. With the final build, successful updates, rekeys during a download and the fail-safe during a download were tested.

| Case | Tries | Result |
| --- | --- | --- |
| Restart at a random time (watchdog, supply on) during a download | 30, both nodes in turn | **30 of 30:** previous image and a session |
| Restart at a random time (watchdog, supply on) from the activation to just after the confirmation | 20, both nodes in turn | **20 of 20:** valid image and a session; 18 times the new one, 2 times the previous one |
| New image that never confirms itself | 1 per node | Previous image back after 40 s |
| Forged image: signature of another image | 3 per node | Refused, `BAD_SIGNATURE` |
| Downgrade: genuine signature, lower security version | 3 per node | Refused, `ROLLBACK` |
| Image of the other node | 3 per node | Refused, `WRONG_NODE` |
| One bit of the image changed | 1 per node | Refused after the download, `BAD_IMAGE` |
| Signature missing | 1 per node | Refused, `BAD_LENGTH` |
| Last block missing | 1 per node | Refused, `SEQUENCE` |
| Activation without the brake | 1 per node | Refused, `NOT_STANDSTILL` |
| Rekey during a download, final build | At 50 and 2,000 frames/s | Download completes, no genuine frame lost |

**Tested on the host only,** with simulated flash and bus:

- Supply failure at every single flash write and erase of a download, an activation and a confirmation
- Every byte of the manifest changed; the signature changed at many places or all zero
- Wrong hardware ID, image version not higher, impossible size, unknown format
- Image cut short, blocks out of order or repeated, a pause that is too long
- Flash that reports errors, a damaged trust anchor, a damaged image at boot
- Update messages forged or replayed on CAN

**Not tested:**

- **Removing the supply during an update.** The watchdog can hit in the middle of a flash write, but the supply stays on.
- A new image that crashes or hangs at once. It relies on the same mechanism as the image that never confirms.
- Both images invalid, on a real board. The bootloader is designed to stay and blink; recovery is through the ST-LINK.
- The handler for flash read errors: it has never been called on a board.
- The CAN cable pulled during a download.
- An activation with a hand on the real pedal, as a recorded test: the test runs press it with a command of a test build.

---

## Why this fits on a real ECU

This is a demonstrator. The table shows how its parts map to a series ECU, and what would have to change.

| Topic | In this project | In a series ECU |
| --- | --- | --- |
| **AUTOSAR SecOC** | The same idea: a CMAC and a freshness value on each frame, checked by the receiver. Own code, not an AUTOSAR module. The counter is sent in full, with a 64-bit tag | The SecOC module with the freshness manager of the vehicle. The handshake would supply its session keys |
| **Key provisioning** | A PC writes the first keys over USB. Later ones are made on the chip and certified with LMS | First keys made or injected in a secure production step, certificates from the manufacturer's PKI |
| **HSM** | None: the application core does all cryptography, and the keys are in normal flash | The HSM holds the private and session keys and computes the CMAC. The application only sees "valid" or "not valid". ML-KEM and LMS would need support in the HSM firmware |
| **UNECE R156** (software updates) | Technical building blocks: signed images, version checks, activation at standstill, return to the previous image | Also the software update management system, the records and the approval that R156 asks for |
| **UNECE R155, ISO/SAE 21434** (cybersecurity) | A threat model and tests for each attack. **No assessment has been done, and no compliance is claimed** | Risk analysis for the vehicle, a cybersecurity management system and an independent assessment |

**Timing budget,** with the figures measured here:

| Need | Budget | Used |
| --- | ---: | ---: |
| Sign and verify one command | 20 ms period | 5.74 + 7.18 µs |
| New session key while driving | No deadline: the old session stays valid | 69.4 ms median, 70.2 ms max |
| Longest main-loop pass during a handshake, node A / node B | 200 ms until the fail-safe | 27.94 / 19.76 ms |
| Session after a reset | Set by the vehicle's start-up time | 99 ms, plus about 29 ms for node A's bootloader; supply ramp not measured |

Node A does not send while it computes, so during a handshake a command can come later than its 20 ms period. A series ECU with a harder deadline would run the key exchange in a low-priority task or in the HSM.

**Design proposals, not built or tested:**

- **Classic CAN.** The 16-byte frame does not fit into 8 bytes of data. It would need a shorter tag and a counter sent only in part, as SecOC allows, or a second frame for the tag. The handshake would still run over ISO-TP, but with many more frames, and would best be done at start-up or when the bus is quiet.
- **More than two ECUs.** Pairwise sessions are simple, but their number grows quickly, and a broadcast would need one tag per receiver. Instead, a key master, such as the gateway, could run this handshake with each ECU and hand out a group key under the pairwise keys. The price: any ECU that holds the group key can imitate the others in the group.

---

## Build it yourself

Plan about an hour. **No hardware?** Do steps 3 and 5: the host tests run the same security code on the PC, with both nodes on a simulated bus.

### 1. Get the parts and tools

| Qty | Part | Notes |
| ---: | --- | --- |
| 2 | [NUCLEO-C562RE](https://www.st.com/en/evaluation-tools/nucleo-c562re.html) | [STM32C562RE](https://www.st.com/en/microcontrollers-microprocessors/stm32c562re.html), onboard CAN FD transceiver and ST-LINK; board manual [UM3615](https://www.st.com/resource/en/user_manual/um3615-stm32c5-nucleo64-board-mb2213-stmicroelectronics.pdf) |
| 2 | USB cable to USB-C | Data cables, not charge-only |
| 3 | Wires, about 30 cm | CANH and CANL twisted, and GND, with plugs that fit CN18 |
| 1 | Multimeter | For the termination check |
| 1 | Base plate, cast acrylic, 200 × 140 × 4 mm | Optional. Drawing for laser cutting: [`securecan-pq-base-plate.dxf`](docs/hardware/securecan-pq-base-plate.dxf), in mm, with M3 holes for the standoffs. The position of the bottom hole of each board is estimated, so that hole is oversized to 5 mm: check it against your board before cutting |
| 6 | M3 nylon standoffs, 15 mm | Optional, three per board |

| Tool | Version used here | For |
| --- | --- | --- |
| Windows | 11 | Everything but the host tests |
| [STM32CubeIDE](https://www.st.com/en/development-tools/stm32cubeide.html) | 2.3.0 | Its **GCC 14.3.1** (required exactly) and its Ninja; the IDE itself is not needed for the build |
| CMake | 3.31.3 (at least 3.21) | On `PATH` |
| [STM32CubeProgrammer](https://www.st.com/en/development-tools/stm32cubeprog.html) | 2.24.0 | `STM32_Programmer_CLI` on `PATH`, usually from `C:\Program Files\STMicroelectronics\STM32Cube\STM32CubeProgrammer\bin` |
| Python | 3.12 (at least 3.10) | Tools and dashboard |
| WSL with Ubuntu | 24.04 (GCC 13.3, CMake 3.28, Ninja 1.11) | Host tests, and making the first keys in step 8 |
| Git | Any recent one | |

STM32CubeMX2 is needed only to change pins or clocks: the generated code is in the repository.

In WSL: `sudo apt install build-essential cmake ninja-build python3`

**You should see:** `STM32_Programmer_CLI --version`, `cmake --version` and `python --version` each answer in a new PowerShell window.

### 2. Set up the hardware

![Labelled photo: node A on the left, node B on the right, the CAN cable between them](docs/media/setup-labelled.jpg)

![Wiring: CN18 pin to pin, JP9 fitted on both boards](docs/media/wiring.png)

1. Leave both boards **without power**.
2. Fit jumper **JP9** on **both** boards. It switches on the 120 Ω termination. Without it the bus does not work at all.
3. Wire the CAN FD connectors **CN18** pin to pin:

   | Node A, CN18 | Signal | Node B, CN18 |
   | ---: | --- | ---: |
   | 1 | CANH | 1 |
   | 2 | CANL | 2 |
   | 3 | GND | 3 |

4. Measure between CANH and CANL, still without power.
5. Connect both boards to the PC at the **ST-LINK USB connector CN1**, not at CN13 (USB1), the user USB port on the opposite side. Each cable gives power, flashing and the serial port (921600 baud, 8N1).

Leave the other jumpers and the solder bridges (SB32, SB34, SB36 for CAN) as delivered. Full pin map: [`docs/pinout.md`](docs/pinout.md).

**You should see:** about 60 Ω between CANH and CANL. 120 Ω means that one JP9 is missing. After plugging in, the power LEDs of both boards are on.

### 3. Clone the repository

```powershell
git clone https://github.com/Bedair/securecan-pq.git
cd securecan-pq
git checkout main
python -m pip install -r dashboard/requirements.txt
```

**You should see:** `git status` says `On branch main`, and pip ends without an error.

### 4. Find the serial numbers and COM ports

```powershell
STM32_Programmer_CLI -l                      # serial numbers of the ST-LINKs ("ST-LINK SN")
python -m serial.tools.list_ports -v         # COM ports, each with its ST-LINK's serial number (SER=...)
```

Device Manager shows the ports too, under "Ports (COM & LPT)" as "STMicroelectronics STLink Virtual COM Port". Unplug one board to see which entry disappears.

**You decide which board is node A.** The boards are the same; a board becomes A or B by the firmware that step 7 writes to it. Put a label on each, and note its serial number and COM port. In the commands below, replace `<SN_A>`, `<SN_B>`, `COM15` (A) and `COM16` (B) by your own.

**You should see:** two serial numbers and two COM ports.

### 5. Run the host tests (WSL)

```powershell
wsl bash tests/run.sh
```

It builds everything twice, normally and with the address and undefined-behaviour sanitizers. The first run takes about 2 minutes.

**You should see**, as the last line: `ALL HOST TESTS PASSED`

### 6. Build the firmware (PowerShell)

```powershell
cd firmware
$env:Path = (Get-Item 'C:\ST\STM32CubeIDE_*\STM32CubeIDE\plugins\*externaltools.ninja.win32*\tools\bin')[-1].FullName + ';' + $env:Path
cmake --preset firmware
cmake --build --preset firmware
cd ..
```

It takes about half a minute. If STM32CubeIDE is not under `C:\ST`, change the path and add `-DARM_TOOLCHAIN_BIN=<folder of arm-none-eabi-gcc>` to the first `cmake` command.

**You should see** in `firmware/build/`:

| File | Size (bytes) |
| --- | ---: |
| `boot_a.bin`, `boot_b.bin` | 11,872 each |
| `securecan_a.bin` | 81,312 |
| `securecan_b.bin` | 82,720 |

The other files there are test programs.

### 7. Install bootloader and firmware (once)

```powershell
python tools/install.py --sn-a <SN_A> --sn-b <SN_B>
```

The first run makes the LMS key for firmware in `keys/lms_firmware/`, which takes 1 to 2 minutes. Then it signs an image for each node and writes it with the bootloader through the ST-LINKs. **It replaces what is on the boards.**

**You should see** one line per node:

```
node A: bootloader (11872 bytes) in both banks, image version 1 (security version 2, 81312 bytes)
node B: bootloader (11872 bytes) in both banks, image version 1 (security version 2, 82720 bytes)
```

LD1 blinks fast on both boards: they have no keys yet, so there is no session.

### 8. Provision the keys (once)

> [!WARNING]
> **Never copy, restore, sync or edit `keys/lms_cert/` and `keys/lms_firmware/`.** An LMS key consists of one-time keys. If an old state comes back, for example from a backup, the same one-time key signs twice, and an attacker can forge signatures. The signer marks each one as used before it signs, but it cannot notice a folder that was put back as a whole. Keep the repository out of cloud-synced folders.
>
> `keys/` holds private keys and is git-ignored. Never publish it.

```powershell
python tools/provision.py --port-a COM15 --sn-a <SN_A> --port-b COM16 --sn-b <SN_B>
```

This makes one ML-KEM-768 and one X25519 key pair per node, and the LMS key for certificates (another 1 to 2 minutes). Each node gets its own private keys and its peer's public keys in a flash slot. The LMS public key goes to the trust anchor pages through the ST-LINK. All of it survives firmware updates.

**You should see** one line per node:

```
node A on COM15: keys (version 1) and trust anchor stored and checked
node B on COM16: keys (version 1) and trust anchor stored and checked
```

After a moment node A's LD1 blinks slowly and node B's LD1 is off: the session is confirmed and the brake is not pressed.

To replace these keys by keys the PC has never seen, rotate both nodes once with the dashboard's `ROTATE` buttons.

### 9. Start the dashboard

```powershell
python dashboard/server.py --port-a COM15 --port-b COM16
```

Open <http://127.0.0.1:8000>. The page is reachable from this PC only.

**You should see** a page like the [screenshot in the demo section](#the-demo):

- Node A and node B **online**, attack **NORMAL**, **PROTECTED**, CMAC **HW**, session **CONFIRMED**.
- "accepted" counts up at 50 frames/s; `BAD_TAG`, `STALE` and `TOO_FAR` stay at 0. A few `NO_SESSION` right after a start are normal.
- The speed goes up and down between 100 and 900 ‰, with both lines on top of each other.
- Hold the **blue button of node A**: LD1 on node B lights up, and the page shows PRESSED and ON.

---

## Demo walkthrough

All buttons are on the dashboard. "LD1" is the green LED of **node B**, the brake light: on = brake, off = no brake, fast blinking = fail-safe. Node A's own LD1 blinks slowly in normal operation, faster during an attack and very fast without a session.

Click `Reset counters` before each step to see its effect alone.

| Action | What to do | LD1 on node B | Dashboard |
| --- | --- | --- | --- |
| Normal operation | `NORMAL`, `PROTECTED` | Off | Only "accepted" rises, 50 per second |
| Brake | Hold node A's blue button | On while held | Pedal PRESSED, brake light ON |
| Spoofing, unprotected | `UNPROTECTED`, `SPOOF` | **Flashes 10 times per second** although nobody brakes | `BAD_TAG` and "rejected, acted on" both rise by 10 per second; applied speed jumps to 1000; warning "false brake command acted on" |
| Spoofing, protected | `PROTECTED`, `SPOOF` | Off, follows only the pedal | `BAD_TAG` rises, "rejected, acted on" does not; the speed line stays smooth |
| Replay, unprotected | `UNPROTECTED`; hold the pedal, click `REPLAY`, release | Goes on flashing after the release: the old brake command | `STALE` and "rejected, acted on" rise |
| Replay, protected | The same with `PROTECTED` | Off after the release | `STALE` rises, "rejected, acted on" does not |
| Tampering, unprotected | `UNPROTECTED`, `TAMPER` | Flashes as with `SPOOF` | `BAD_TAG` and "rejected, acted on" rise; applied speed jumps to 1000 |
| Tampering, protected | `PROTECTED`, `TAMPER` | Off | `BAD_TAG` rises, "rejected, acted on" does not |
| Handshake replay, unprotected | `UNPROTECTED`, `HS_REPLAY` | Off, unless the old frames had the brake set | `BAD_TAG` and "rejected, acted on" rise; the replayed handshake is still refused, "node B refused the latest: BAD_CONFIRM"; the session stays CONFIRMED |
| Handshake replay, protected | `PROTECTED`, `HS_REPLAY` | Off | The same, but "rejected, acted on" does not rise |
| New session key | `NORMAL`, `REKEY` | No change | Session number +1, time of each step, 42 frames, about 69 ms in total; the frame counter in the log restarts |
| CMAC in software | `Software`, then `Hardware` | No change | CMAC badge SW; time to verify goes from about 7 to about 16 µs and back |
| Key rotation | `ROTATE A` or `ROTATE B` | No change | Version of that node's keys rises in both rows, "Certificates accepted" +1 on both, a new session; "in use on both nodes after … ms", about 344 |
| Forged certificate | `Forged` under "Send a wrong certificate" | No change | "Bad signature" +1 on both nodes; key versions stay |
| Replayed certificate | `Replayed` (rotate once before) | No change | "Old version" +1 on both nodes |
| Certificate of another node | `Wrong node` | No change | "Wrong node" +1 on both nodes |
| Firmware update of node B | `UPDATE B`; when the page asks for the brake, hold node A's button until it reports the confirmation | On while the button is held, then blinks fast for a moment while node B restarts, then on again | Download runs to 100 % in about 3 s; new version, other flash bank, state "confirmed"; node B's counters start again at 0 |
| Firmware update of node A | `UPDATE A`, the same way; hold node A's button | On, then fast blinking while node A restarts, then on again | The same for node A |
| Forged image | `Forged` under "Send a wrong image" | No change | "Bad signature" +1 on both nodes; the running firmware stays |
| Old image | `Rollback` | No change | "Rollback" +1 on both nodes |
| Image of the other node | `Wrong node` | No change | "Wrong node" +1 on both nodes |

- **Without the brake** an update stays ready but does not start. The page waits for up to a minute.
- `UPDATE` sends the images of the last build. Each update uses up one LMS signature, and so does each rotation.
- **Node B's blue button** switches between PROTECTED and UNPROTECTED as well.
- **Fail-safe:** pull node A's USB cable. LD1 on node B blinks fast after 200 ms. Plug it in again, and the link comes back by itself.

---

## Reproduce the results

Both boards connected, installed and provisioned, and the dashboard closed. PowerShell, in the repository folder:

```powershell
$SN    = '--sn-a','<SN_A>','--sn-b','<SN_B>'
$PORTS = '--port-a','COM15','--port-b','COM16'
```

| Results table | Command | Time |
| --- | --- | ---: |
| [Attack tests](#attack-tests-60-s-per-attack-mode), fail-safe | `python tools/attack_test.py @SN @PORTS` | 15 min |
| [Key agreement](#key-agreement) | `python tools/handshake_test.py @SN @PORTS` | 1 min |
| ... 100 restarts of node B without a rejected frame | `python tools/rekey_test.py @SN`, while `python dashboard/server.py @PORTS` runs in a second window | 5 min |
| [Faster Keccak](#key-agreement): ML-KEM, portable and XKCP | `python tools/mlkem_test.py --node B --sn <SN_B> --port COM16 --runs 5000` | 8 min |
| ... handshake and rates of the portable build | In `firmware`: `cmake --preset portable`, `cmake --build --preset portable`. Then `$env:SECURECAN_BUILD = 'build-portable'`, `handshake_test.py` and `measure.py` as in this table, `Remove-Item Env:SECURECAN_BUILD` and `python tools/install.py @SN` | 6 min |
| [Key rotation](#key-rotation-1) | `python tools/rotate_test.py @PORTS` | 18 min |
| [Firmware update](#firmware-update-1) | The block below | 16 min |
| [Cost of protection](#cost-of-protection-at-50-framess), frame rates | `python tools/measure.py @SN @PORTS` | 3 min |
| Flash and RAM | `python tools/size_report.py` (no board needed) | Seconds |
| Robustness: ISO-TP | `python tools/isotp_test.py @SN @PORTS` | 1 min |
| Robustness: checks on the board | `python tools/crypto_test.py --node A --sn <SN_A> --port COM15` (host tests first) | 1 min |
| Robustness: 10 minutes of traffic | `python tools/link_test.py @SN @PORTS`, then `python tools/install.py @SN` | 10 min |

The firmware update tests need a build of node A in which a command presses the brake, and at the end the normal firmware again:

```powershell
python tools/install.py @SN --image-a bench_a.bin --reset-security
foreach ($part in 'updates','attacks','download','activation','rollback') { python tools/update_test.py --part $part @PORTS }
python tools/install.py @SN --reset-security
```

- Each test prints `PASSED` or `FAILED` at the end and writes a log to `captures/` (git-ignored). The logs contain no keys.
- `rekey_test.py` and `dashboard_test.py` also need `python -m pip install websockets`.
- The times are for the test itself. Installing the firmware first, which most tests do, adds some seconds.
- **The comparison with protocol v1** can't be repeated from this branch. The v1 figures come from the version tagged `v1.0-submission`.

---

## Testing

| Level | What runs | How |
| --- | --- | --- |
| Host unit tests | ML-KEM-768 KATs, NIST ACVP and Wycheproof (656 cases), X25519 (RFC 7748, 518 Wycheproof cases), HKDF (RFC 5869), AES-256-CMAC (NIST SP 800-38B), LMS (RFC 8554), the LMS signer, ISO-TP, handshake, key rotation, bootloader and firmware update, SecOC/freshness, NVM, CLI; normal and with ASan/UBSan | `bash tests/run.sh` |
| Simulated bus | ISO-TP loss/reordering/timeouts, handshake with wrong keys, every transcript byte changed, low-order points, replays, TRNG faults, forged `REQUEST`; key rotation and firmware update with a simulated supply failure at every flash operation | Part of the host tests |
| Fault injection | 204 deliberately injected faults: 201 caught by the tests, 3 without any effect | Copies of the code with one fault each, against the host tests |
| On target | Known-answer vectors on the board, the same 656 ACVP and Wycheproof cases, 5,000 random ML-KEM runs against portable C, link, ISO-TP, handshake, attack, key rotation and firmware update tests | `tools/*_test.py` (see `docs/phase2.md`–`docs/phase11.md`) |

Example board test (both boards connected):

```powershell
python tools/attack_test.py --sn-a <SN_A> --port-a COM15 --sn-b <SN_B> --port-b COM16
```

Expected values in tests come only from official vectors, never from running the code under test.

---

## Troubleshooting

| Problem | Cause and fix |
| --- | --- |
| `Wrong compiler` or `arm-none-eabi-gcc 14.3.1 not found` | The build takes only GCC 14.3.1 from STM32CubeIDE and never one from `PATH`. Install STM32CubeIDE 2.3.0 under `C:\ST`, or pass `-DARM_TOOLCHAIN_BIN=<its bin folder>` with `cmake --fresh --preset firmware` |
| `OLD_KEY_PAGE` | The board has keys in the format of an earlier version. Run `provision.py` once (step 8) |
| Session stays `NO_SESSION` | Never provisioned, or only one board was: run step 8 for both together. Otherwise check the bus, see "No CAN traffic". After several quick restarts node B may wait up to 32 s; press `REKEY` |
| A node is **offline** on the dashboard | Wrong COM port, or the cable is not at CN1. Check step 4 and restart the server with the right ports |
| `COM…: Access is denied` | Another program has the port. Close the dashboard before `update.py`, `rotate.py`, `provision.py` and the tests, and close serial terminals. Only `rekey_test.py` needs the dashboard running |
| `... is not node A with the current firmware` | The two COM ports or serial numbers are swapped (step 4), or step 7 is missing |
| `BAD_TAG` after a restart | A few `NO_SESSION` are normal then: node A still sends under the old session. `BAD_TAG` is not. Check that the attack mode is `NORMAL`, and that both boards have firmware of the same build (step 7); early versions had this fault |
| No CAN traffic, LD1 on node B keeps blinking fast | JP9 fitted on both boards? About 60 Ω without power? CN18 wired 1–1, 2–2, 3–3? With your own firmware changes: PE2 must be LOW, HIGH puts the transceiver in standby |
| LD1 blinks fast after a test program, nothing on the serial port | `link_test.py` and hand-flashed test programs overwrite the bootloader. Run `install.py` |
| **A board no longer boots** | Erase it completely and start again, see below |
| `signer: ... signatures were made, journal.txt says ...` | A program was stopped while it signed. Run `python tools/lms_signer.py recover cert` (or `firmware`). Never repair the files by hand |
| LMS signatures running low | `python tools/lms_signer.py status cert` and `status firmware` show what is left of 32,768. When a key is used up, see below |

**Full chip erase.** It deletes firmware, keys and trust anchors of this board. The keys on the PC stay.

```powershell
STM32_Programmer_CLI -c port=SWD sn=<SN> mode=UR -e all
python tools/install.py --sn-a <SN_A> --sn-b <SN_B>
python tools/provision.py --port-a COM15 --sn-a <SN_A> --port-b COM16 --sn-b <SN_B>
```

**A new LMS key.** Move the old folder out of `keys/` and never sign with it again. The boards take the new trust anchor only through the ST-LINK.

- Certificates: move `keys/lms_cert/` and `keys/key_certs/`, then run `provision.py`.
- Firmware: move `keys/lms_firmware/` and `keys/firmware/` (it holds images signed with the old key), then run `install.py`.

---

## FAQ

**Why a hybrid, and not ML-KEM alone?** ML-KEM is young. With X25519 beside it, an attacker has to break both. It costs one more CAN FD frame and about 21 ms per rekey.

**Why CMAC, not GMAC?** AUTOSAR SecOC uses CMAC, and a repeated value does not break it. With GMAC, a single repeated nonce can reveal the authentication key.

**Why LMS for signatures, not ML-DSA?** LMS rests only on the hash function, here SHA-256, which the STM32C5 computes in hardware: a check takes 21 ms instead of 158 ms in software. The signature has 1,616 bytes and the public key 60; ML-DSA-65 has 3,309 and 1,952. The price is that the signer must never use a one-time key twice. That is acceptable for one signing PC, but not for the nodes, which is why they don't sign.

**Why is nothing encrypted?** The danger on a vehicle bus is a false command, not a command that somebody reads. As in SecOC, frames are authenticated and stay readable for diagnosis. The session key would allow encryption, but it would add cost without stopping any of the attacks shown here.

**Why is readout protection off?** These are development boards, which are flashed and tested through the ST-LINK all the time. So anyone with the board in hand can read its keys. A product must enable readout and write protection; see [Limitations](#limitations).

---

## Repository layout

```
firmware/
  cubemx/              STM32CubeMX2 project (securecan.ioc2) and generated code (do not edit)
  app/                 main.c, node_a.c, node_b.c, attack.c, board and port layers
  boot/                bootloader
  lib/                 mlkem, x25519, kdf, handshake, isotp, secoc, cmac_hw, cmac_sw,
                       freshness, can_link, nvm, telemetry, cli, metrics, lms, rotate, image, boot, update
  third_party/         mlkem-native v2.1.0, Keccak from XKCP, Monocypher 4.0.3, pinned and unmodified (with checksums)
  cmake/               arm-none-eabi toolchain file, pinned to GCC 14.3.1
tests/                 host unit tests and known-answer tests (CMake, runs under WSL/Linux)
dashboard/             Python server + static web page
tools/                 installing, provisioning, LMS signer, key rotation, firmware update, board test scripts, size and stack reports
docs/                  spec with threat model, pinout, measurements, per-phase notes, pictures, base plate drawing
```

---

## Documentation map

| File | What it is |
| --- | --- |
| [`docs/spec.md`](docs/spec.md) | The master specification: requirements, protocol, threat model, test plan |
| [`docs/measurements.md`](docs/measurements.md) | Every measured figure, by phase |
| [`docs/pinout.md`](docs/pinout.md) | Pins, solder bridges and CAN wiring |
| [`docs/phase1.md`](docs/phase1.md) | ML-KEM-768 library on the host, static stack and size analysis |
| [`docs/phase2.md`](docs/phase2.md) | Hardware bring-up: clocks, CAN FD bit timing, two-board exchange |
| [`docs/phase3.md`](docs/phase3.md) | Crypto on the chip: TRNG, HKDF, AES-256-CMAC in hardware and software |
| [`docs/phase4.md`](docs/phase4.md) | ISO-TP over CAN FD |
| [`docs/phase5.md`](docs/phase5.md) | The first handshake (protocol v1) and provisioning |
| [`docs/phase6.md`](docs/phase6.md) | Secured frames, fail-safe and the four attacks |
| [`docs/phase7.md`](docs/phase7.md) | Dashboard, telemetry, commands and measurements |
| [`docs/phase8.md`](docs/phase8.md) | Hybrid key agreement (protocol v2) and its cost |
| [`docs/phase9.md`](docs/phase9.md) | LMS-signed key rotation |
| [`docs/phase10.md`](docs/phase10.md) | Bootloader and LMS-signed firmware updates |
| [`docs/phase11.md`](docs/phase11.md) | Faster Keccak with XKCP, constant-time checks |
| [`docs/hardware/securecan-pq-base-plate.dxf`](docs/hardware/securecan-pq-base-plate.dxf) | Drawing of the optional acrylic base plate, 200 × 140 × 4 mm |
| [`docs/media/`](docs/media) | Photos and drawings of this page |

Third-party code: [`THIRD_PARTY.md`](THIRD_PARTY.md), [`firmware/third_party/README.md`](firmware/third_party/README.md), [`tools/third_party/README.md`](tools/third_party/README.md). Test vectors: [`tests/vectors/README.md`](tests/vectors/README.md).

---

## Security limitations

What an attacker or an assessor would point out first, and what would fix it:

| Limitation | Impact | Fix |
| --- | --- | --- |
| **No readout or write protection** (RDP, WRP) | With the board in hand and an ST-LINK, anyone can read the keys and replace the bootloader or the trust anchors | Enable RDP, and WRP on the bootloader and anchor pages, at the end of production |
| **Keys in normal flash,** in plain form | A readout, or a fault in the firmware that leaks memory, exposes the long-term keys. An attacker can then pose as that node | HSM or secure storage, or keys wrapped with a hardware unique key |
| **`REQUEST` is not authenticated** | A forged one causes extra rekeys. It is rate-limited, reveals no key and does not end the running session | Authenticate it with a long-term key |
| **No protection against flooding** | A device that fills the bus stops the commands. Node B then goes to its safe state, but the function is lost | Gateway with filters and rate limits, separate networks, intrusion detection |
| **No side-channel evaluation** | Power or electromagnetic measurements, or injected faults, might reveal keys. Only timing was checked, for single functions | Laboratory evaluation, hardened implementations, HSM |
| **LMS keys have a state** | If the signer ever uses a one-time key twice, for example after an old backup is restored, signatures can be forged | Sign in an HSM that keeps the counter, or use a stateless scheme such as SLH-DSA |
| **The signing PC is trusted** | Whoever controls it can sign keys and firmware, or provision new key pages | Offline signing service with access control, production mode without `PROV` |
| **Some attacks tested on the host only:** forged `REQUEST`, counter too far ahead, wrong static key, low-order X25519 point, changed handshake messages, v1 `HELLO` | The same code runs on the boards, but its behaviour there against these attacks is not shown | Repeat them on the boards with a separate attacker node |
| **Limits of the test setup:** two boards on one short cable, attacker inside node A, restarts by watchdog with the supply on, update failure cases on an earlier build | No evidence for a foreign device on the bus, a real harness, a lost supply or temperature | Third node as attacker, supply switched by a relay, tests in a vehicle environment |
| **No certification** and no independent review | Nobody but the project itself has checked the security claims | Independent review, assessment to ISO/SAE 21434 |

---

## Limitations

- **Demo-grade key storage:** the first keys are provisioned from a PC, and all keys are stored in flash with readout protection **off** during development. Rotate the keys and enable RDP and write protection before any real use.
- **The PC is trusted:** it holds the LMS signing keys, and whoever controls its USB link can provision new key pages, but not change the trust anchors.
- **Bootloader and trust anchors can't be updated in the field**, and their pages have no hardware write protection yet (only the firmware refuses to write them).
- A new image must get its session within 40 s of its start. If the other node is off just then, the previous image comes back and the update has to be repeated.
- A node B that restarts several times within seconds may wait up to 32 s for its session, because node A limits how often it answers `REQUEST`.
- **Unauthenticated `REQUEST`:** a forged one can trigger extra (rate-limited) rekeys, but can't reveal keys or break the running session.
- **No protection** against bus flooding or side-channel attacks; the implementation is not certified.
- With constant rekeys (every 0.5 s), no frame was lost at up to 3,250 frames/s, but some were at 3,500. The demo runs at 50 frames/s.
- X25519 runs as portable C and is now the slowest single step.
- **Forward secrecy rests on X25519 alone.** After a leak of the long-term keys, an attacker who also has a quantum computer could compute old session keys from recorded handshakes. The impact is low, because SecureCAN authenticates but does not encrypt: recorded frames were readable anyway, and the key of a finished session can't forge frames in a new one. An ephemeral ML-KEM key would close the gap.
- Not yet measured: pedal-to-brake-light latency and power-up time including supply ramp (need a logic analyser).

**This is a research and demonstration project, not production automotive software.** Have any design based on it reviewed by qualified security engineers before use in a vehicle.

---

## Roadmap

- Wrap stored keys with the hardware unique key (HUK) on the STM32C5A3 and enable readout and write protection
- Security gateway with two FDCAN buses and Ethernet reporting
- Group keys for more than two nodes
- Cortex-M33-optimised X25519

---

## Licence and acknowledgements

- **Project code:** [MIT](LICENSE), © 2026 Mohamed Ali Bedair. Third-party code and ST's generated code in `firmware/cubemx/` keep their own licences, all of them permissive and compatible with MIT: see [`THIRD_PARTY.md`](THIRD_PARTY.md).
- **[mlkem-native](https://github.com/pq-code-package/mlkem-native)** (PQ Code Package), vendored unmodified under its own licence (Apache-2.0 / ISC / MIT); see `firmware/third_party/mlkem-native/LICENSE`.
- **[XKCP](https://github.com/XKCP/XKCP)** (Keccak Team and contributors), Keccak-f[1600] for ARMv7-M by Ronny Van Keer, vendored unmodified under CC0-1.0; see `firmware/third_party/README.md`.
- **[Monocypher](https://monocypher.org)** (Loup Vaillant and contributors), vendored unmodified under BSD-2-Clause OR CC0-1.0; see `firmware/third_party/monocypher/LICENCE.md`.
- **[pyhsslms](https://github.com/russhousley/pyhsslms)** (Russ Housley), vendored unmodified under BSD 3-clause for the PC signer; see `tools/third_party/README.md`.
- **[Project Wycheproof](https://github.com/C2SP/wycheproof)** ML-KEM-768 and X25519 test vectors (Apache-2.0), used by tests only.
- **NIST** (National Institute of Standards and Technology): ML-KEM test vectors from [ACVP-Server](https://github.com/usnistgov/ACVP-Server), used by tests only; notice and sources in `tests/vectors/`.
- **STMicroelectronics** STM32CubeMX2, HAL2 and the NUCLEO-C562RE board documentation (UM3615).
- Standards: NIST FIPS 203 (ML-KEM), RFC 7748 (X25519), NIST SP 800-38B (CMAC), RFC 5869 (HKDF), RFC 8554 (LMS), ISO 15765-2 (ISO-TP), AUTOSAR SecOC concepts.
- This project was developed with the help of Claude (Anthropic) as a coding assistant.

Author: **Mohamed Ali Bedair** ([@Bedair](https://github.com/Bedair))
