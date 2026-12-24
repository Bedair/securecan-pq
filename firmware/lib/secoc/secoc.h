/* Secured application frames, in the manner of AUTOSAR SecOC (docs/spec.md).
 *
 *   Frame:     payload (4) | freshness counter (4) | tag (8)          little-endian
 *   MAC input: CAN ID (4) | Data ID (2) | payload (4) | counter (4)
 *   Tag:       leftmost 8 bytes of AES-256-CMAC under the session key
 *
 * The confirmation tags of the handshake use the same key, but their input is 33 bytes long, so one
 * can never pass as the other. */
#ifndef SECOC_H
#define SECOC_H

#include <stdbool.h>
#include <stdint.h>

#include "cmac_hw.h"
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

/* Builds a frame. On failure the frame is all zero. */
__attribute__((warn_unused_result)) bool secoc_sign(const cmac_hw_t *key, secoc_message_t message,
                                                    const uint8_t payload[SECOC_PAYLOAD_BYTES],
                                                    uint32_t counter,
                                                    uint8_t frame[SECOC_FRAME_BYTES]);

/* The counter in a frame. Not verified. */
uint32_t secoc_counter(const uint8_t frame[SECOC_FRAME_BYTES]);

/* Receiving side. After a rekey it accepts the previous session too, until the first valid frame of
 * the new one: the sender changes over later than the receiver, or, if the last handshake message was
 * lost, not at all. Each session has its own counter, so nothing can be replayed. */
typedef struct {
    cmac_hw_t key; /* Secret */
    freshness_rx_t freshness;
} secoc_session_t;

typedef struct {
    secoc_session_t current;
    secoc_session_t previous;
} secoc_rx_t;

void secoc_rx_init(secoc_rx_t *rx);
void secoc_rx_new_session(secoc_rx_t *rx, const cmac_hw_t *key); /* Copies the key */
void secoc_rx_clear(secoc_rx_t *rx);

/* Judges a frame of SECOC_FRAME_BYTES. The tag is checked first; a counter counts only with it. */
__attribute__((warn_unused_result)) secoc_verdict_t secoc_rx_verify(
    secoc_rx_t *rx, secoc_message_t message, const uint8_t frame[SECOC_FRAME_BYTES]);

/* "OK", "BAD_TAG", ... */
const char *secoc_verdict_name(secoc_verdict_t verdict);

#endif
