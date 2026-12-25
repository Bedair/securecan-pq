/* Secured application frames, in the manner of AUTOSAR SecOC (docs/spec.md).
 *
 *   Frame:     payload (4) | freshness counter (4) | tag (8)          little-endian
 *   MAC input: CAN ID (4) | Data ID (2) | payload (4) | counter (4)
 *   Tag:       leftmost 8 bytes of AES-256-CMAC under the session key
 *
 * The confirmation tags of the handshake use the same key, but their input is 33 bytes long, so one
 * can never pass as the other.
 *
 * The CMAC runs on the AES block. For the benchmark it can be switched to software, which gives the same
 * tags; its table lookups are not constant-time, so that is for measuring only. */
#ifndef SECOC_H
#define SECOC_H

#include <stdbool.h>
#include <stdint.h>

#include "cmac_hw.h"
#include "cmac_sw.h"
#include "freshness.h"

#define SECOC_PAYLOAD_BYTES 4U
#define SECOC_TAG_BYTES     8U
#define SECOC_FRAME_BYTES   16U

typedef struct {
    uint32_t can_id;
    uint16_t data_id; /* Not transmitted; both nodes know it */
} secoc_message_t;

/* SPEED_CMD, the only application message. */
#define SECOC_SPEED_CMD ((secoc_message_t){.can_id = 0x100U, .data_id = 0x0001U})

typedef enum {
    SECOC_OK,
    SECOC_BAD_TAG,
    SECOC_STALE,     /* Right tag, but this or a later counter was already accepted */
    SECOC_TOO_FAR,   /* Right tag, but the counter jumps too far ahead */
    SECOC_NO_SESSION
} secoc_verdict_t;

/* A session key, ready for both CMACs. Secret. */
typedef struct {
    cmac_hw_t hw;
    cmac_sw_t sw;
} secoc_key_t;

/* From a confirmed session. On failure the key is cleared and signs or verifies nothing. */
bool secoc_key_init(secoc_key_t *key, const cmac_hw_t *session);
void secoc_key_clear(secoc_key_t *key);

/* Which CMAC secoc_sign() and secoc_rx_verify() use. Hardware at first. */
void secoc_use_software(bool software);
bool secoc_uses_software(void);

/* Builds a frame. On failure the frame is all zero. */
__attribute__((warn_unused_result)) bool secoc_sign(const secoc_key_t *key,
                                                    secoc_message_t message,
                                                    const uint8_t payload[SECOC_PAYLOAD_BYTES],
                                                    uint32_t counter,
                                                    uint8_t frame[SECOC_FRAME_BYTES]);

/* The counter in a frame. Not verified. */
uint32_t secoc_counter(const uint8_t frame[SECOC_FRAME_BYTES]);

/* Receiving side. After a rekey it accepts the previous session too, until the first valid frame of
 * the new one: the sender changes over later than the receiver, or, if the last handshake message was
 * lost, not at all. Each session has its own counter, so nothing can be replayed. */
typedef struct {
    secoc_key_t key;
    freshness_rx_t freshness;
} secoc_session_t;

typedef struct {
    secoc_session_t current;
    secoc_session_t previous;
} secoc_rx_t;

void secoc_rx_init(secoc_rx_t *rx);
void secoc_rx_new_session(secoc_rx_t *rx, const cmac_hw_t *session);
void secoc_rx_clear(secoc_rx_t *rx);

/* Judges a frame of SECOC_FRAME_BYTES. The tag is checked first; a counter counts only with it. */
__attribute__((warn_unused_result)) secoc_verdict_t secoc_rx_verify(
    secoc_rx_t *rx, secoc_message_t message, const uint8_t frame[SECOC_FRAME_BYTES]);

/* "OK", "BAD_TAG", ... */
const char *secoc_verdict_name(secoc_verdict_t verdict);

#endif
