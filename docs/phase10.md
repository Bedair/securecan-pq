# Phase 10: LMS-signed firmware updates

Date: 2026-12-27. Two boards. All host and board tests **passed**; follow-ups from Phase 11 are included. Activation with a hand on the real pedal is left for the bench. All figures come from the boards unless a line says otherwise.

A node takes a new firmware image while it goes on working, checks it completely, and starts it only at standstill. An
image counts only with an LMS signature (RFC 8554), which a quantum computer does not break. An image that does not
work is replaced by the previous one without help. The design follows the ideas of UNECE R156; it is not an assessment
against it.

## Two slots by bank swap

| | **Bank swap** (chosen) | Two link addresses |
| --- | --- | --- |
| Images per version | One; it always runs at 0x08006000 | Two builds, or the right one must be sent for the free slot |
| Writing while the program runs | Yes: the slots are in different banks, and only the bank that is written is blocked | Yes, if the slots are in different banks too |
| Switching | Option bit `SWAP_BANK` and a reset | The bootloader jumps |
| Bootloader | One copy in each bank | One copy |
| Power loss while switching | The option keeps its old value | Nothing is written |

- The STM32C562RE has two banks of 256 KB and can exchange their addresses (RM0522, "Bank swapping"; ST's example
  `hal/flash/swap_banks`). RM0522 on a reset during the change: "the original option-byte value is kept".
- One signature and one image per version, whatever slot is free, decided it. The second bootloader copy costs 16 KB.
- The boot address stays 0x08000000 in both states, so the bootloader must be in both banks.

| Page in each bank | Offset | Content | Written by |
| --- | --- | --- | --- |
| 0–1 | 0x00000 | Bootloader, up to 16256 bytes | ST-LINK only |
| 1, last 128 bytes | 0x03F80 | Trust anchor for firmware: `SCQF`, HSS public key (60), SHA-256 | ST-LINK only |
| 2 | 0x04000 | Slot: manifest (68), signature (1616); marks at 0x04700 | Update |
| 3–26 | 0x06000 | Slot: image, up to 192 KB | Update |
| 27 | 0x36000 | Log of security versions | Firmware |
| 28 | 0x38000 | Trust anchor for key certificates, `SCQA`; the same in both banks | ST-LINK only |
| 29, 30 | 0x3A000 | Key slots | Firmware |
| 31 | 0x3E000 | Not used | – |

- The bank that runs starts at 0x08000000, the other one at 0x08040000.
- **Protection of bootloader and anchors:** the flash driver refuses their pages, and no command reaches them. The
  hardware write protection (option bytes WRPS) is **not** set, as readout protection is not: both belong to a product,
  not to the development boards.
- **Key slots** are now four. New key sets go into the bank that does not run, so writing does not hold up the program.
  After an update the current set is in the running bank until the next rotation erases it there.
- The last 64 bytes of RAM carry a few numbers through a reset: time in the bootloader, trial or not, flash read errors.

## Image

Manifest, 68 bytes, numbers little-endian. The HSS signature follows it and covers all of it.

| Field | Bytes | Checked |
| --- | ---: | --- |
| `"SecureCAN-PQ fw v1"` | 18 | Equal |
| Node, `A` or `B` | 1 | This node |
| Format, 1 | 1 | Equal |
| Hardware ID, 0x05620001 | 4 | Equal |
| Image version | 4 | Higher than the running one |
| Security version | 4 | Not lower than the stored one |
| Image size | 4 | Fits the slot, a multiple of 16 |
| SHA-256 of the image | 32 | HASH block, over what is in the flash |

- Everything but the last line is checked before anything is erased. Each rejection is counted by its reason.
- **Security version:** the highest one that a confirmed image has had is kept in both banks. It never goes
  down. `update.py --security` raises it when older images must not come back.

## Two banks, one state

What stays the same in an update, a swap and a rollback, and why (question from the review, answered in Phase 11):

| | Where | Update, swap, rollback |
| --- | --- | --- |
| **Keys** | Two slots in each bank. The firmware always reads all four and takes the highest valid version | Never written by them. After a swap the same four slots are there, only at other addresses |
| **Certificate anchor** | The same page in both banks, written together by `provision.py` through the ST-LINK | Never written by any firmware, so the two copies cannot become different. A node reads the one in the bank it runs from |
| **Security version** | A log in each bank; the higher one counts, for bootloader and firmware | Written only by a confirmed image |

- **The security version is committed only after the new image is confirmed:** true from the start. `upd_confirm()` first writes the
  CONFIRMED mark and reads it back; only then does it raise the version. A trial that ends in a rollback has written nothing.
- **Both banks always hold the same committed version:** this was **not** true and is fixed. The first version of this phase
  wrote each new entry into one bank only. The limit was still right, because the higher log counts, but the banks
  differed. Now each commit goes into both banks, first the one that does not run.
- **A rollback cannot make them differ:** it happens only before the confirmation, so before the first of the two writes.
- **Power loss between the two writes:** the image is confirmed by then and stays, and the higher version already counts.
  The next start of the firmware copies it into the other bank. A full page is erased only while the other one holds the limit.
- The `fw` line of the telemetry shows both logs: `log1` and `log2`.

**The update reset tests again, with the fix.** Every image in them would raise the security version by 1. After each restart the
test compared both logs with the version of the last confirmed image.

| Test on the boards | Result |
| --- | --- |
| 30 restarts in a download | The previous image and a session each time; both banks still at 2, nothing committed |
| 20 restarts from the activation to just after the confirmation | 18 times the new image, once back from a trial, once the previous image. Both banks equal every time, at the end 11 / 11 (A) and 12 / 12 (B) |
| An image that never confirms, on each node | Not committed during its 40 s trial, nor after the rollback |
| The log of one bank erased through the ST-LINK, then the other's, on each node | Both equal again at the next start |

A restart between the two writes cannot be told apart here, because the next start repairs it. The host tests cover it: they cut the power at every write and
erase of a commit, with room in the pages and with full ones. Of 10 deliberate faults in the new code, 4 were missed at first.
Tests were added: 9 are caught now, and 1 has no effect because no caller can reach it.

## Bootloader

`firmware/boot/` with `lib/boot`, `lib/image` and `lib/lms`; its own CMake target. It has no way to receive anything.

1. It starts the watchdog. LD1 blinks fast, on node B the pattern of the fail-safe. The brake output is not driven otherwise.
2. It looks at both slots. An image may start if it is complete and either CONFIRMED, or ACTIVATED and not yet STARTED.
3. Of those it takes the highest version, and checks manifest, LMS signature and SHA-256. If one fails, it tries the other slot.
4. If the image is in the other bank, it swaps the banks and resets. The bootloader there does the same again.
5. For a trial it writes STARTED first. Then it puts the clocks and peripherals back and starts the image.

| Mark (16 bytes, written once) | By | When |
| --- | --- | --- |
| COMPLETE | Running image | Signature and SHA-256 are right, manifest stored |
| ACTIVATED | Running image | Activation at standstill |
| STARTED | Bootloader | Just before the first start |
| CONFIRMED | New image | After its first successful handshake |

- **Rollback:** an image that was STARTED but not CONFIRMED is never started again. So any reset before the confirmation
  brings the previous image back.
- **Watchdog:** 2 s for a confirmed image, which refreshes it in every pass of the main loop. 40 s for a trial, and nothing
  refreshes it until the image has confirmed itself. 40 s because node A may answer a REQUEST only after 32 s.
- **A mark that was cut off** by a power loss does not count, except STARTED, which counts as soon as anything is there.
- Without any valid image the bootloader stays and blinks. Then only the ST-LINK helps.

## Download and activation

```
 PC                         Node A (gateway)                     Node B
 34 manifest, signature ----> brings each request -- CAN ------> checks it, erases its free slot
 36 n, 2048 bytes ----------> to its target, and --------------> writes the block
 ...                          the answer back
 37 ------------------------> --------------------------------> SHA-256 over the flash, COMPLETE
 31 activate ---------------> only with the brake pressed -----> only if its last valid frame says brake:
                                                                 ACTIVATED, reset, trial, handshake, CONFIRMED
```

- **Services** in the style of UDS (ISO 14229): 0x34, 0x36, 0x37, and 0x31 (RoutineControl 0xF001) for the activation. A
  refusal is `7F`, the service, a UDS code and our own reason. It is not a complete UDS server.
- **Node A** updates itself with the same code, without CAN.
- **On CAN** each message ends with a counter (4) and 8 bytes of CMAC under the session key, over
  `"SecureCAN-PQ upd"`, sender, message and counter. The signature protects the image anyway; this keeps a stranger on
  the bus from erasing the free slot or activating.
- **Lost answers:** a block sent again with the same number is answered again and written once. A rekey in the middle
  can cost one retry.
- **Standstill:** node A looks at its pedal; node B at its last valid frame, not older than 200 ms, even when it is
  UNPROTECTED. Otherwise the answer is `NOT_STANDSTILL` and the image stays ready.
- After a reset, a download starts again from the beginning.

## PC tools

| Tool | Does |
| --- | --- |
| `install.py` | Once per board, through the ST-LINK: bootloader and firmware anchor in both banks, first signed image |
| `provision.py` | As before; now writes the certificate anchor into both banks |
| `update.py A\|B` | Builds, signs, sends, waits for the brake, and reports the confirmation |
| `lms_signer.py` | `create`, `status` and `recover` for each of the two keys |
| `update_test.py` | The board tests below |

- **Two LMS keys**, both `LMS_SHA256_M32_H15` with `LMOTS_SHA256_N32_W8`: `keys/lms_cert/` and `keys/lms_firmware/`, each
  with its own state, journal and tree. A key refuses to sign for the other purpose. The safeguards are those of Phase 9.
- H15 gives 32768 signatures instead of 1024. The signature grew from 1456 to 1616 bytes. Making both keys took 178 s on the PC.
- The H10 key of Phase 9 in `keys/lms/` is no longer used. Its certificates are refused by the new anchor.

## Results

`tools/update_test.py`, logs `captures/update_*_20261227_*.txt` (not in git). The last run of each part is with the final firmware.

| 11 updates of each node at 50 frames/s | Node B (73664 bytes), median / max | Node A (72416 bytes), median / max |
| --- | ---: | ---: |
| Whole download, clock of the PC (ms) | **2661 / 2680** | **2139 / 2150** |
| ... signature check and erasing (ms) | 100.5 / 104.4 | 94.7 / 97.9 |
| ... the image in blocks of 2 KB (ms) | 2552 / 2570 | 2033 / 2045 |
| ... check of the whole image (ms) | 8.6 / 9.6 | 11.1 / 11.6 |
| **Activation to confirmed session** (ms) | **257 / 263** | **274 / 283** |
| ... of it in the bootloader, two starts (ms) | 59.4 / 65.0 | 60.6 / 69.0 |
| SHA-256 of the image, HASH block (ms) | 2.76 / 2.77 | 2.72 / 2.73 |
| **Legitimate frames lost or rejected during the downloads** | **0 of 3437, both nodes together** | |

- **The bootloader takes 28 to 30 ms** at a normal start: one LMS check, about 22 ms, and one SHA-256. With it, start of the
  program to session is 112 ms, and that does not include the bootloader. The time depends on the signature.
- For node A the image is that of the bench build (below); the release image has 72224 bytes.
- During the activation node B gets no frames or cannot use them: about 0.26 to 0.28 s, so its fail-safe acts
  after 200 ms. The vehicle stands still then.

| No disruption during a download | Node A | Node B |
| --- | ---: | ---: |
| Longest pass of the main loop, download for B (ms) | 1.65 | 5.81 |
| Longest pass of the main loop, download for A (ms) | 6.43 | 0.46 |
| ... handshake alone, for comparison (ms) | 34.07 | 22.01 |
| Flash read errors | 0 | 0 |

- **Higher load:** downloads for each node with 2000 frames/s asked for and 3 rekeys in the middle lost no frame.
- **Fail-safe worst case during a download:** 200.002 ms after the last valid frame, frames stopped 14 times.
- **Key rotation right after an update**, when the old set is in the running bank: no frame lost, longest pass 32.83 / 21.64 ms,
  as before an update.

| Restarts by the watchdog, which waits for nothing | Download | Activation |
| --- | ---: | ---: |
| Restarts | 30 | 20 |
| **Valid image and a session afterwards** | **30** | **20** |
| Still on the previous image | 30 | 2 |
| Trial cut off, back to the previous image | 0 | 3 |
| New image, confirmed | 0 | 15 |

- The restarts of the activation are spread over about 300 ms, up to just after the confirmation, on both nodes in turn.
- **An image that never confirms** (`noconfirm_a`, `noconfirm_b`: a working image with a session) was stopped by the watchdog and
  replaced after 40.3 s on node B and 39.7 s on node A. The previous one ran again, confirmed.

| Wrong image, 3 of each, to each node | Node A | Node B |
| --- | --- | --- |
| Forged: genuine image, signature of another one | `BAD_SIGNATURE` | `BAD_SIGNATURE` |
| Rollback: genuinely signed, lower security version | `ROLLBACK` | `ROLLBACK` |
| Wrong node: the other node's image | `WRONG_NODE` | `WRONG_NODE` |
| One bit of the image changed / then activated all the same | `BAD_IMAGE` / `SEQUENCE` | `BAD_IMAGE` / `SEQUENCE` |
| No signature / the last block missing | `BAD_LENGTH` / `SEQUENCE` | `BAD_LENGTH` / `SEQUENCE` |
| Activation without the brake | `NOT_STANDSTILL` | `NOT_STANDSTILL` |

The first three are counted and have a button in the dashboard. No frame was lost. The rows below them were tried once each.

| Size (bytes) | Phase 9, A / B | Phase 10, A / B | Difference |
| --- | ---: | ---: | ---: |
| Flash, whole program | 66374 / 67913 | 73716 / 75295 | +7342 / +7382 |
| Flash, security code without the software CMAC | 38986 / 39201 | 46615 / 46882 | +7629 / +7681 |
| Static RAM, whole program | 31231 / 30121 | 37482 / 36373 | +6251 / +6252 |
| Bootloader, of 16256 available in each bank | – | 11864 / 11864 | – |
| Peak stack, of 40960 reserved | 23376 / 23376 | 23464 / 23504 | +88 / +128 |

| RAM of 131072 bytes | Node A | Node B |
| --- | ---: | ---: |
| Before this phase's main work (H15 anchor only): static data and the reserved stack | 73232 | 72112 |
| ... free | 57840 | 58960 |
| Now, with the 64 bytes passed on by the bootloader | 79064 | 77952 |
| ... **free** | **52008** | **53120** |

- The flash went mainly to the update (4937) and the flash driver (576). The RAM went to the update (5728), of it two
  buffers of 2 KB, and to ISO-TP's longer messages.

**Before the main work**

- **New anchors:** rotation with the new certificate anchor passed: 5 rotations and 12 more at 2000 and 2500 frames/s asked for, no frame lost.
- **Flash read-error handler:** a counter `nmi` is now in the telemetry. It fired after **0 of 20** restarts aimed at the
  writing of the key set, 16 of which cut it off. It has not fired in any later test either. So the handler has
  never run on these boards. The host tests cover what follows it: how the code treats a slot that cannot be read.

**Everything else, again with this firmware** (Phase 9 in brackets where it differs)

| Test | Result |
| --- | --- |
| Attacks, 60 s each, PROTECTED | 2260 of 2260 attack frames and 46 of 46 replayed handshakes rejected; 0 of 15123 legitimate frames lost |
| Fail-safe while node B computes a handshake, 100 times | 200.000 to 200.002 ms |
| 100 handshakes, REKEY to CONFIRMED | 81.23 ms median, 82.22 ms max, all at the first try (81.17 / 81.31) |
| Start of the program to CONFIRMED, node A; the bootloader comes on top | 112 ms (106) |
| Highest tested rate without loss, a rekey every 0.5 s | 2500 frames/s |
| Rekey and restart test | 120 rekeys and 100 restarts of node B: 0 legitimate frames refused as bad or lost |
| Key rotation | 22 rotations and 12 more at 2000 and 2500 frames/s asked for: no frame lost; 344 ms median, 360 ms max. 70 restarts of node B, 15 of which cut the writing off: always valid keys and a session |
| ISO-TP | 2400 messages of 2838 bytes, none lost; 16.18 ms median A to B, 16.09 ms B to A |

## Tests

| Level | What | Result |
| --- | --- | --- |
| Host, image | Every byte of manifest and signature changed in turn; wrong node, hardware, lower security version, truncated image, image byte changed, missing signature; marks and log cut off at every write | Passed |
| Host, update | Whole update of both nodes over the simulated bus with a simulated flash and the real choice of the bootloader; lost, repeated and overlapping messages; refused activation; trial that confirms and one that does not; power loss at every flash operation | Passed |
| Host, in total | 30 tests, normal and with the address and undefined-behaviour sanitizers | Passed |
| Fault injection | 44 deliberate faults in image, bootloader choice, update and key slots. 5 were missed at first; tests were added | 44 caught |
| Board, vectors | All checks of Phase 9 again; H15 signatures | Passed |
| Board, dashboard | Every button, the new ones included | Passed |

- **Bench build:** nobody can press the pedal 40 times in a script. `bench_a.bin` is node A's firmware with one more command,
  `BRAKE <0|1>`. It is used only by `update_test.py`; the release firmware has no such command. **Activation with a hand on
  the real button has not been tested here.**
- **Key search:** captures, signed images, build outputs and all files that git would pick up were searched for pieces of every
  private key and all LMS seeds: none found.

## Found while testing

- **Each rekey was 1.1 ms slower on node B.** The new image wrote its confirmation at the first session, but looked it up in
  the flash again at every later one. Now this happens once per start.
- **`crypto_test.py` overwrote a trust anchor.** Its test vectors reached to 0x08077EC8, over one bank's anchor and key slots.
  Node A then refused a rotation with `NO_ANCHOR`, after an update had moved it to that bank. **Fixed in Phase 11:** program and
  vectors now end below the log, the anchor and the key slots, and the tool puts the firmware back at the end, also after a
  failure or Ctrl+C. Then it checks that the node starts with its keys. `isotp_test.py` puts the firmware back too.
- **A restart between the CONFIRMED mark and its report** looked like a failure to the test, but was right: the image has the
  mark and goes on running. The test now judges by the mark.

## Limits

- **Bootloader and anchors cannot be updated in the field**, and their pages have no hardware write protection.
- **The flash read-error handler (NMI) is untested on hardware.** It has never run on these boards: no restart has left a place
  that could not be read. Only the host tests cover what follows it.
- **RDP is off**, so an ST-LINK can read the keys and replace everything.
- **A trial depends on the other node.** If no session comes within 40 s, a good image goes back too, and the update has to
  be repeated. One node at a time is updated.
- **The confirmation proves a session**, not that everything else in the new image works.
- **The image is signed, not encrypted.** Whoever listens on the bus can read it.
- **The PC is trusted**, as before: it holds both signing keys.
- **A forged request costs time:** the signature check runs in slices beside the normal work.
- **Without a session node B cannot be updated** over CAN; node A can through its UART.
- **Neither slot valid:** the node stays in the bootloader until the ST-LINK helps.

## Try it

```powershell
# once: bootloader, first image, then keys and trust anchor
python tools/install.py --sn-a <SN> --sn-b <SN>
python tools/provision.py --port-a COM15 --sn-a <SN> --port-b COM16 --sn-b <SN>

python tools/update.py B            # then hold node A's button when asked; or the dashboard's UPDATE buttons
python tools/update.py A

# board tests, without a hand on the button
python tools/install.py --sn-a <SN> --sn-b <SN> --image-a bench_a.bin --reset-security
python tools/update_test.py --part updates      # also attacks, download, activation, rollback
python tools/install.py --sn-a <SN> --sn-b <SN> --reset-security  # back to the release firmware
```
