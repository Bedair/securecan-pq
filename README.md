# SecureCAN PQ

**Quantum-safe, authenticated CAN FD on the STM32C5.**

SecureCAN PQ protects a CAN FD vehicle network against spoofed, replayed and tampered messages, and makes its key exchange ready for the post-quantum era. At every power-up, two STM32C5 ECUs agree a fresh 256-bit session key with a **hybrid of ML-KEM-768 (FIPS 203) and X25519 (RFC 7748)** over the CAN FD bus, in about **99 ms** after the program starts. The key stays secret if either of the two is broken. Every frame after that carries a hardware **AES-256-CMAC** tag and a freshness counter, checked in about **7 µs**. All of it runs on a low-cost Cortex-M33 microcontroller, with no external security chip.

The nodes can also **replace their long-term keys while the link runs**: the new private keys are made on the chip and never leave it, and the public keys count only with an **LMS** signature (RFC 8554), which is quantum-safe as well.

And they take **LMS-signed firmware updates over CAN FD** while they go on working: a small bootloader checks every image at every start, a new one gets a single trial, and the previous one comes back if it fails.

> Entry for the **STM32Cube Innovation Challenge** (Elektor × STMicroelectronics).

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
- [Hardware](#hardware)
- [Repository layout](#repository-layout)
- [Getting started](#getting-started)
- [Testing](#testing)
- [Limitations](#limitations)
- [Roadmap](#roadmap)
- [Licence and acknowledgements](#licence-and-acknowledgements)

---

## The demo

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

Attack frames are injected at 10 Hz on the same CAN ID as the real traffic, which keeps flowing, so the receiver can't filter them by ID. It has to rely on cryptography.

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
- **LMS-signed key rotation:** new static keys made on the chip, certified with a hash-based signature and stored in two power-fail-safe slots, in about 0.35 s and without losing a frame.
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
| AES accelerator (256-bit keys) | AES-256-CMAC on every frame, built on hardware AES-ECB (HAL2 has no CMAC mode) | 5.5 µs sign, 7.0 µs verify per 16-byte frame |
| HASH / HMAC block | SHA-256 transcript hash, HKDF-SHA-256 session-key derivation, LMS signature check | 0.12 ms per handshake; LMS check 21 ms (software: 158 ms); a whole firmware image 2.8 ms |
| True RNG | Handshake nonces, ephemeral X25519 keys, ML-KEM randomness and new static keys; retry and clean abort on any RNG fault | Fault path tested by stopping the RNG clock |
| Cortex-M33 @ 144 MHz | ML-KEM-768 (mlkem-native, Keccak in assembly from XKCP) and X25519 (Monocypher, portable C) | Encaps 7.7 ms, decaps 8.8 ms, X25519 10.3 ms |
| 128 KB RAM / 512 KB flash | Whole stack including ML-KEM, key rotation and updates; two flash banks for A/B images | Peak stack 22.9 KB; security code 54.4 KB flash, 27.7 KB static RAM; bootloader 11.6 KB |
| FDCAN + onboard transceiver | 64-byte frames with bit-rate switching; ISO-TP for handshake messages, certificates and firmware | 1153-byte message in 6.7 ms, 2838 bytes in 16.2 ms |
| TIM2 | 200 ms fail-safe, independent of the main loop | Worst case 200.002 ms |
| DWT cycle counter | Cycle-accurate timing of every crypto step | All figures in this README |

**STM32Cube ecosystem:** configured in **STM32CubeMX2**, using the **HAL2** drivers, built and debugged with **STM32CubeIDE for VS Code** (Arm GCC 14.3.1), flashed with **STM32CubeProgrammer**. The FDCAN kernel clock comes directly from the board's 24 MHz crystal, for exact bit timing.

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
- On **any failure** both nodes keep the old keys and wipe the new ones. Each slot has a version and a checksum, and the nodes always hold at least one key set in common, so a power loss at any moment is safe.
- The **trust anchor**, an LMS public key (`LMS_SHA256_M32_H15`, `LMOTS_SHA256_N32_W8`), has its own flash page. Only the ST-LINK can write it, never CAN or UART.
- Details: [`docs/phase9.md`](docs/phase9.md).

### Firmware update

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
| Cut the power during a key rotation | Two key slots with checksums, old one erased last | 70 restarts at random points and during the flash write |
| Send a forged or changed firmware image | LMS signature over the manifest, SHA-256 over the image, checked before activation and at every start | `Forged` button |
| Send an old, genuine image with a known weakness | Security version, never below the stored one | `Rollback` button |
| Send the other node's image | Node and hardware ID are signed | `Wrong node` button |
| Activate an update while driving | Brake pressed, checked by both nodes | Board test |
| Cut the power during an update, or send an image that does not work | Free slot only; one trial start | 50 restarts, and test images that never confirm |
| Forge a `REQUEST` | Rate-limited; the running session stays valid | Host tests (accepted limitation) |
| Send frames with a far-future counter | Acceptance window (max +4096) | Host tests |

**Coding rules enforced in the code base:** keys, shared secrets and session keys are never printed, logged or sent in telemetry; secrets are zeroized after use; every tag and confirmation is compared in constant time; target randomness comes only from the hardware TRNG; test RNGs can't be linked into firmware.

**Out of scope:** bus flooding and other denial of service, physical key extraction from a captured board, a compromised node that holds the keys, and side-channel attacks.

---

## Results

All figures were measured on the boards at 144 MHz with the DWT cycle counter (medians of 100 runs unless stated).

### Attack tests (60 s per attack mode)

| Result | Protection ON | Protection OFF |
| --- | --- | --- |
| Attack frames acted on | **0 of 2,260** | 2,260 of 2,260 |
| False braking from `SPOOF` and `TAMPER` | **0** | 1,200 of 1,200 frames |
| Replayed handshakes accepted | **0 of 92** | – |
| Legitimate frames lost or rejected | **0 of 15,123** | 0 of 15,126 |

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
| Flash, node B | 73.7 KB | 82.2 KB |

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
| New ML-KEM-768 and X25519 key pairs on the chip | 21.1 ms |
| Legitimate frames lost or rejected during 22 rotations | **0** |
| Forged, replayed and wrong-node certificates accepted | **0 of 9** on both nodes |
| Restarts of node B at random points of a rotation, back with valid keys and a session | **50 of 50** |
| ... while it was writing the new keys to flash | **20 of 20**, 14 of them with the write cut off |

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
| CMAC sign / verify per frame | **5.5 / 7.0 µs** | 12.9 / 15.6 µs |
| CPU load, node A / node B | **0.32 / 0.65 %** | 0.36 / 0.70 % |
| Highest secured frame rate without loss | 6,759 frames/s | 6,775 frames/s |

- **Bus load:** 0.74 % measured (0.70 % calculated). The bus, not the crypto, limits the frame rate.
- **Fail-safe:** worst case 200.002 ms over 100 random bus stops, 33 of them while node B computed a handshake.
- **Robustness:** 10 minutes of traffic (30,051 frames) with zero bus errors; 2,400 ISO-TP transfers of 2,838 bytes without error; 4,020 crypto checks passed on the board.
- **Static vs measured stack:** static call-graph analysis predicted 21.7 KB for ML-KEM decapsulation before any hardware arrived; the board measured 21.7 KB.

Full tables: [`docs/measurements.md`](docs/measurements.md).

---

## Hardware

| Qty | Part | Notes |
| --- | --- | --- |
| 2 | [NUCLEO-C562RE](https://www.st.com/en/evaluation-tools/nucleo-c562re.html) | STM32C562RE, onboard CAN FD transceiver |
| 1 | Twisted pair, ~30 cm | CAN bus between the boards |
| 1 | Laser-cut acrylic base, 200 × 140 × 4 mm (optional) | DXF in the repository |
| 6 | M3 nylon standoffs, 15 mm (optional) | Three per board |

### Wiring

| Item | Setting |
| --- | --- |
| CAN connector CN18 | Pin 1 CANH, pin 2 CANL, pin 3 GND, wired pin-to-pin between the boards |
| Termination | Fit jumper **JP9** on **both** boards (120 Ω each; about 60 Ω between CANH and CANL with power off) |
| FDCAN1 | TX = PB9, RX = PB8 |
| Transceiver mode | PE2 driven LOW (normal mode); HIGH = standby |
| Solder bridges | SB32, SB34, SB36 fitted (default) |
| Console | ST-LINK virtual COM port, 921600 baud, 8N1 |

Full pin map: [`docs/pinout.md`](docs/pinout.md).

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
docs/                  spec, pinout, measurements, threat model, per-phase notes, evidence logs
```

---

## Getting started

### Prerequisites

- **Windows** with STM32CubeMX2, STM32CubeIDE for VS Code (bundled Arm GCC 14.3.1, CMake, Ninja) and STM32CubeProgrammer
- **WSL (Ubuntu)** or Linux with `gcc`, `cmake`, `ninja-build` for the host tests
- **Python 3.10+** with `pip install pyserial fastapi uvicorn`
- Two NUCLEO-C562RE boards, wired as above

The firmware build only accepts the pinned **GCC 14.3.1** and stops with "Wrong compiler" otherwise.

### 1. Run the host tests (WSL)

```bash
bash tests/run.sh          # should end with: ALL HOST TESTS PASSED
```

### 2. Build the firmware (PowerShell)

```powershell
cd firmware
$env:Path = (Get-Item 'C:\ST\STM32CubeIDE_2.3.0\STM32CubeIDE\plugins\*externaltools.ninja.win32*\tools\bin').FullName + ';' + $env:Path
cmake --preset firmware
cmake --build --preset firmware     # builds bootloader and firmware for both nodes
```

Adjust the STM32CubeIDE path to your installation.

### 3. Install bootloader and firmware (once)

```powershell
cd ..
python tools/install.py --sn-a <SERIAL_A> --sn-b <SERIAL_B>
```

It makes the LMS key for firmware, signs a first image for each node, and writes them with the bootloader through the ST-LINKs. `STM32_Programmer_CLI -l` lists the connected ST-LINK serial numbers. The test programs of the early phases overwrite the bootloader; run `install.py` again after them (`crypto_test.py`, `isotp_test.py` and `mlkem_test.py` do it themselves).

### 4. Provision the keys (once)

```powershell
python tools/provision.py --port-a COM15 --sn-a <SERIAL_A> --port-b COM16 --sn-b <SERIAL_B>
```

This generates one ML-KEM-768 and one X25519 key pair per node and the LMS key for certificates into `keys/` (git-ignored). Making an LMS key takes about 1.5 minutes. It writes each node's own private keys and its peer's public keys to a key slot in flash, and the LMS public key to the trust anchor pages through the ST-LINK. Both survive firmware updates. **Coming from an earlier version:** the firmware refuses the old key page (`OLD_KEY_PAGE`); run the command above once.

**Never copy or restore `keys/lms_cert/` or `keys/lms_firmware/`:** an LMS key must not sign twice with the same one-time key. To replace the provisioned keys by keys the PC has never seen, rotate both nodes once: `python tools/rotate.py B`, then `A`, or the dashboard's buttons.

### 5. Update the firmware over CAN

```powershell
python tools/update.py B          # builds, signs, sends; then hold node A's user button to activate it
```

Use `A` for node A. The dashboard's UPDATE buttons send the last build in the same way.

### 6. Start the dashboard

```powershell
python dashboard/server.py
```

Open <http://127.0.0.1:8000>. The boards handshake automatically at power-up; the page shows the session, every frame, and buttons for `MODE` (attacks), `CRYPTO` (hardware/software), `REKEY`, `RESET_STATS`, key rotation, wrong certificates, firmware updates and wrong images.

---

## Testing

| Level | What runs | How |
| --- | --- | --- |
| Host unit tests | ML-KEM-768 KATs, NIST ACVP and Wycheproof (656 cases), X25519 (RFC 7748, 518 Wycheproof cases), HKDF (RFC 5869), AES-256-CMAC (NIST SP 800-38B), LMS (RFC 8554), the LMS signer, ISO-TP, handshake, key rotation, bootloader and firmware update, SecOC/freshness, NVM, CLI; normal and with ASan/UBSan | `bash tests/run.sh` |
| Simulated bus | ISO-TP loss/reordering/timeouts, handshake with wrong keys, every transcript byte changed, low-order points, replays, TRNG faults, forged `REQUEST`; key rotation and firmware update with power loss at every flash operation | Part of the host tests |
| Fault injection | 174 deliberately injected faults: 171 caught by the tests, 3 without any effect | Host tests |
| On target | Known-answer vectors on the board, the same 656 ACVP and Wycheproof cases, 5,000 random ML-KEM runs against portable C, link, ISO-TP, handshake, attack, key rotation and firmware update tests | `tools/*_test.py` (see `docs/phase2.md`–`docs/phase11.md`) |

Example board test (both boards connected):

```powershell
python tools/attack_test.py --sn-a <SERIAL_A> --port-a COM15 --sn-b <SERIAL_B> --port-b COM16
```

Expected values in tests come only from official vectors, never from running the code under test.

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

- **Project code:** licence to be chosen by the author (add a `LICENSE` file before publishing).
- **[mlkem-native](https://github.com/pq-code-package/mlkem-native)** (PQ Code Package), vendored unmodified under its own licence (Apache-2.0 / ISC / MIT); see `firmware/third_party/mlkem-native/LICENSE`.
- **[XKCP](https://github.com/XKCP/XKCP)** (Keccak Team and contributors), Keccak-f[1600] for ARMv7-M by Ronny Van Keer, vendored unmodified under CC0-1.0; see `firmware/third_party/README.md`.
- All third-party code and test vectors with versions and licences: [`THIRD_PARTY.md`](THIRD_PARTY.md).
- **[Monocypher](https://monocypher.org)** (Loup Vaillant and contributors), vendored unmodified under BSD-2-Clause OR CC0-1.0; see `firmware/third_party/monocypher/LICENCE.md`.
- **[pyhsslms](https://github.com/russhousley/pyhsslms)** (Russ Housley), vendored unmodified under BSD 3-clause for the PC signer; see `tools/third_party/README.md`.
- **[Project Wycheproof](https://github.com/C2SP/wycheproof)** ML-KEM-768 and X25519 test vectors (Apache-2.0), used by tests only.
- **NIST** (National Institute of Standards and Technology): ML-KEM test vectors from [ACVP-Server](https://github.com/usnistgov/ACVP-Server), used by tests only; notice and sources in `tests/vectors/`.
- **STMicroelectronics** STM32CubeMX2, HAL2 and the NUCLEO-C562RE board documentation (UM3615).
- Standards: NIST FIPS 203 (ML-KEM), RFC 7748 (X25519), NIST SP 800-38B (CMAC), RFC 5869 (HKDF), RFC 8554 (LMS), ISO 15765-2 (ISO-TP), AUTOSAR SecOC concepts.

Author: **Mohamed Ali Bedair** ([@Bedair](https://github.com/Bedair))