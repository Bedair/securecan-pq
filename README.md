# SecureCAN PQ

**Quantum-safe, authenticated CAN FD on the STM32C5.**

SecureCAN PQ protects a CAN FD vehicle network against spoofed, replayed and tampered messages, and makes its key exchange ready for the post-quantum era. At every power-up, two STM32C5 ECUs agree a fresh 256-bit session key with **ML-KEM-768 (FIPS 203)** over the CAN FD bus, in about **61 ms**. Every frame after that carries a hardware **AES-256-CMAC** tag and a freshness counter, checked in about **7 µs**. All of it runs on a low-cost Cortex-M33 microcontroller, with no external security chip.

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
- **The hard part is fitting post-quantum crypto into CAN.** ML-KEM keys and ciphertexts are over 1 KB, while a CAN FD frame holds 64 bytes, and the target is an entry-level MCU. SecureCAN PQ shows this works, and measures exactly what it costs.

---

## Highlights

- **Post-quantum key agreement:** mutually authenticated ML-KEM-768 handshake, 41 CAN FD frames, about 61 ms from start to a confirmed session.
- **SecOC-style frame protection:** AES-256-CMAC (64-bit tag) on the STM32C5's hardware AES, with a 32-bit freshness counter.
- **Make before break:** both nodes keep the current session until a new one is confirmed, so a disturbed rekey never drops the link. After a node B restart, node A holds its next frame until both confirmations are done, so no legitimate frame is rejected at the switch.
- **Deterministic fail-safe:** node B goes to a safe state 200 ms after the last valid frame, enforced by a hardware timer interrupt, independent of the crypto.
- **Almost free at runtime:** under 1 % CPU and under 1 % bus load at 50 frames/s.
- **Tested hard:** official known-answer vectors on host and target, sanitizers, simulated-bus tests, fault injection, and automated attack runs on the boards.
- **Live dashboard:** handshake steps, every frame in green or red with the rejection reason, counters, timing and attack controls.

---

## Architecture

```mermaid
flowchart LR
    subgraph A["Node A · sensor ECU (NUCLEO-C562RE)"]
        A1["Brake pedal<br/>(user button B1)"] --> A2["ML-KEM-768 handshake<br/>(initiator)"]
        A2 --> A3["AES-256-CMAC sign<br/>+ freshness counter"]
        A3 --> A4["FDCAN TX<br/>0x100, 0x700"]
    end
    subgraph B["Node B · actuator ECU (NUCLEO-C562RE)"]
        B1["FDCAN RX<br/>ring buffer"] --> B2["ML-KEM-768 handshake<br/>(responder)"]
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
| HASH / HMAC block | SHA-256 transcript hash, HKDF-SHA-256 session-key derivation | 0.11 ms per handshake |
| True RNG | Handshake nonces and ML-KEM randomness; retry and clean abort on any RNG fault | Fault path tested by stopping the RNG clock |
| Cortex-M33 @ 144 MHz | ML-KEM-768 in portable C (mlkem-native) | Encaps 10.5–11.0 ms, decaps 11.8–12.3 ms |
| 128 KB RAM / 512 KB flash | Whole stack including ML-KEM, ISO-TP buffers and keys | Peak stack 22.1 KB; security code 23.3 KB flash, 9.3 KB static RAM |
| FDCAN + onboard transceiver | 64-byte frames with bit-rate switching; ISO-TP for handshake messages | 1121-byte message in 6.5 ms |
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
| `0x700` | A | Handshake messages and A's ISO-TP flow control |
| `0x701` | B | Handshake messages, B's ISO-TP flow control, and `REQUEST` |

Bus: 500 kbit/s nominal, 2 Mbit/s data phase, bit-rate switching on.

### Handshake (every power-up, and on `REKEY`)

Each node is provisioned once with its **own ML-KEM-768 decapsulation key** and its **peer's encapsulation key**.

```mermaid
sequenceDiagram
    participant A as Node A (initiator)
    participant B as Node B (responder)
    A->>B: HELLO (nonce_A, 32 B)
    Note over B: ct_A, ss_1 = Encaps(ek_A)
    B->>A: CT_A (ct_A 1088 B, nonce_B)
    Note over A: ss_1 = Decaps(ct_A)<br/>ct_B, ss_2 = Encaps(ek_B)
    A->>B: CT_B (ct_B 1088 B)
    Note over B: ss_2 = Decaps(ct_B)
    Note over A,B: K = HKDF-SHA-256(salt = nonce_A‖nonce_B,<br/>IKM = ss_1‖ss_2, info = "SecureCAN-PQ v1"‖SHA-256(transcript))
    A->>B: CONFIRM_A = CMAC(K, role‖transcript hash)
    B->>A: CONFIRM_B = CMAC(K, role‖transcript hash)
    Note over A,B: Application traffic starts only after both confirmations verify
```

- Only B can open `ct_B` and only A can open `ct_A`, and the key needs both secrets, so **each side authenticates the other**.
- Fresh randomness on both sides makes **every session key new**, so a replayed handshake can't recreate an old key.
- Large messages travel as **ISO-TP** over 64-byte CAN FD frames (a 1121-byte message takes 18 data frames plus flow control).
- If node B restarts alone, it sends a one-byte `REQUEST` every second until node A starts a new handshake. Node A answers at most one `REQUEST` every 2 s.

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
| Impersonate a node in the handshake | Only the holder of the provisioned decapsulation key can derive the key | Host tests |
| Recover a long-term key with a future quantum computer | Long-term keys are ML-KEM-768, not ECDH/RSA | Design |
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
| Legitimate frames lost or rejected | **0 of 12,100** | 0 of 12,100 |

### Key agreement

| Measurement | Result |
| --- | --- |
| `REKEY` to confirmed session | **60.7 ms** median and max, 100 of 100 at the first try |
| Program start to confirmed session | 62 ms |
| Node B restart to secured link again | about 70 ms, 0 legitimate frames rejected in 100 restarts |
| ML-KEM compute / ISO-TP transfers / HKDF | about 45 ms / 13.4 ms / 0.11 ms |
| CAN FD frames per handshake | 41 |

### Cost of protection at 50 frames/s

| Measurement | Hardware crypto | Software crypto |
| --- | --- | --- |
| CMAC sign / verify per frame | **5.5 / 7.0 µs** | 12.2 / 14.3 µs |
| CPU load, node A / node B | **0.20 / 0.60 %** | 0.23 / 0.65 % |
| Highest secured frame rate without loss | 6,765 frames/s | 6,781 frames/s |

- **Bus load:** 0.74 % measured (0.70 % calculated). The bus, not the crypto, limits the frame rate.
- **Fail-safe:** worst case 200.002 ms over 100 random bus stops, 21 of them during an ML-KEM computation.
- **Robustness:** 10 minutes of traffic (30,051 frames) with zero bus errors; 2,000 ISO-TP transfers of 1,121 bytes without error; 2,208 known-answer checks passed on the board.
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
  lib/                 mlkem, kdf, handshake, isotp, secoc, cmac_hw, cmac_sw, freshness,
                       can_link, nvm, telemetry, cli, metrics
  third_party/         mlkem-native v2.1.0, pinned and unmodified (with checksums)
  cmake/               arm-none-eabi toolchain file, pinned to GCC 14.3.1
tests/                 host unit tests and known-answer tests (CMake, runs under WSL/Linux)
dashboard/             Python server + static web page
tools/                 provisioning, key generation, board test scripts, size and stack reports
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
cmake --build --preset firmware     # builds securecan_a.elf and securecan_b.elf
```

Adjust the STM32CubeIDE path to your installation.

### 3. Flash each board by its ST-LINK serial number

```powershell
STM32_Programmer_CLI -c port=SWD sn=<SERIAL_A> -w build\securecan_a.elf -v -rst
STM32_Programmer_CLI -c port=SWD sn=<SERIAL_B> -w build\securecan_b.elf -v -rst
```

`STM32_Programmer_CLI -l` lists the connected ST-LINK serial numbers.

### 4. Provision the keys (once)

`tools/provision.py` generates one ML-KEM-768 key pair per node into `keys/` (git-ignored) and writes each node's own decapsulation key and its peer's encapsulation key to a dedicated flash page over the CLI. Usage and options are in [`docs/phase5.md`](docs/phase5.md). The key page survives reflashing the application.

### 5. Start the dashboard

```powershell
python dashboard/server.py
```

Open <http://127.0.0.1:8000>. The boards handshake automatically at power-up; the page shows the session, every frame, and buttons for `MODE` (attacks), `CRYPTO` (hardware/software), `REKEY` and `RESET_STATS`.

---

## Testing

| Level | What runs | How |
| --- | --- | --- |
| Host unit tests | ML-KEM-768 KATs, HKDF (RFC 5869), AES-256-CMAC (NIST SP 800-38B), ISO-TP, handshake, SecOC/freshness, NVM, CLI; normal and with ASan/UBSan | `bash tests/run.sh` |
| Simulated bus | ISO-TP loss/reordering/timeouts, handshake with wrong keys, flipped bits, replays, TRNG faults, forged `REQUEST` | Part of the host tests |
| Fault injection | 44 deliberately injected faults, all caught by the tests | Host tests |
| Library suites | mlkem-native's NIST ACVP (435) and Wycheproof (202) suites | Run once on the full release |
| On target | Known-answer vectors on the board, link, ISO-TP, handshake and attack tests | `tools/*_test.py` (see `docs/phase2.md`–`docs/phase7.md`) |

Example board test (both boards connected):

```powershell
python tools/attack_test.py --sn-a <SERIAL_A> --port-a COM15 --sn-b <SERIAL_B> --port-b COM16
```

Expected values in tests come only from official vectors, never from running the code under test.

---

## Limitations

- **Demo-grade key storage:** keys are provisioned from a PC and stored in flash with readout protection **off** during development. Generate fresh keys and enable RDP before any real use.
- **Unauthenticated `REQUEST`:** a forged one can trigger extra (rate-limited) rekeys, but can't reveal keys or break the running session.
- **No protection** against bus flooding or side-channel attacks; the implementation is not certified.
- At 2,500 frames/s, a few frames were lost during rekeys (the demo runs at 50 frames/s).
- ML-KEM runs as portable C, without Cortex-M33 assembly optimisation.
- Not yet measured: pedal-to-brake-light latency and power-up time including supply ramp (need a logic analyser).

**This is a research and demonstration project, not production automotive software.** Have any design based on it reviewed by qualified security engineers before use in a vehicle.

---

## Roadmap

- Wrap stored keys with the hardware unique key (HUK) on the STM32C5A3 and enable readout protection
- Hybrid X25519 + ML-KEM key agreement for the transition period
- Post-quantum signed firmware and key updates (LMS, using the HASH accelerator)
- Security gateway with two FDCAN buses and Ethernet reporting
- Group keys for more than two nodes
- Cortex-M33-optimised ML-KEM

---

## Licence and acknowledgements

- **Project code:** licence to be chosen by the author (add a `LICENSE` file before publishing).
- **[mlkem-native](https://github.com/pq-code-package/mlkem-native)** (PQ Code Package), vendored unmodified under its own licence (Apache-2.0 / ISC / MIT); see `firmware/third_party/mlkem-native/LICENSE`.
- **STMicroelectronics** STM32CubeMX2, HAL2 and the NUCLEO-C562RE board documentation (UM3615).
- Standards: NIST FIPS 203 (ML-KEM), NIST SP 800-38B (CMAC), RFC 5869 (HKDF), ISO 15765-2 (ISO-TP), AUTOSAR SecOC concepts.

Author: **Mohamed Ali Bedair** ([@Bedair](https://github.com/Bedair))