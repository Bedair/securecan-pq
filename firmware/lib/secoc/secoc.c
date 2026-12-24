#include "secoc.h"

#include <string.h>

#include "secmem.h"

#define COUNTER_AT SECOC_PAYLOAD_BYTES
#define TAG_AT     (SECOC_PAYLOAD_BYTES + 4U)
#define INPUT_LEN  (4U + 2U + TAG_AT)

_Static_assert(TAG_AT + SECOC_TAG_BYTES == SECOC_FRAME_BYTES, "frame layout");

static void put_le(uint8_t *out, uint32_t value, uint32_t bytes)
{
    for (uint32_t i = 0; i < bytes; i++) {
        out[i] = (uint8_t)(value >> (8U * i));
    }
}

static void mac_input(secoc_message_t message, const uint8_t *frame, uint8_t input[INPUT_LEN])
{
    put_le(input, message.can_id, 4U);
    put_le(input + 4, message.data_id, 2U);
    memcpy(input + 6, frame, TAG_AT); /* Payload and counter as in the frame */
}

bool secoc_sign(const cmac_hw_t *key, secoc_message_t message,
                const uint8_t payload[SECOC_PAYLOAD_BYTES], uint32_t counter,
                uint8_t frame[SECOC_FRAME_BYTES])
{
    uint8_t input[INPUT_LEN];
    bool ok;

    memcpy(frame, payload, SECOC_PAYLOAD_BYTES);
    put_le(frame + COUNTER_AT, counter, 4U);
    mac_input(message, frame, input);
    ok = cmac_hw_sign(key, input, sizeof input, frame + TAG_AT, SECOC_TAG_BYTES);
    if (!ok) {
        memset(frame, 0, SECOC_FRAME_BYTES);
    }
    return ok;
}

uint32_t secoc_counter(const uint8_t frame[SECOC_FRAME_BYTES])
{
    uint32_t counter = 0;

    for (uint32_t i = 0; i < 4U; i++) {
        counter |= (uint32_t)frame[COUNTER_AT + i] << (8U * i);
    }
    return counter;
}

static void clear_session(secoc_session_t *session)
{
    if (session->key.ready) {
        cmac_hw_clear(&session->key);
    }
    secmem_zero(session, sizeof *session);
}

void secoc_rx_init(secoc_rx_t *rx)
{
    memset(rx, 0, sizeof *rx);
}

void secoc_rx_new_session(secoc_rx_t *rx, const cmac_hw_t *key)
{
    /* A previous session is still there only if the sender never used the current one. Then it is the
     * one in use, and stays. */
    if (!rx->previous.key.ready) {
        rx->previous = rx->current;
    }
    rx->current.key = *key;
    freshness_rx_init(&rx->current.freshness);
}

void secoc_rx_clear(secoc_rx_t *rx)
{
    clear_session(&rx->current);
    clear_session(&rx->previous);
}

static secoc_verdict_t verify(secoc_session_t *session, secoc_message_t message,
                              const uint8_t *frame)
{
    uint8_t input[INPUT_LEN];
    uint32_t counter = secoc_counter(frame);

    mac_input(message, frame, input);
    if (!cmac_hw_verify(&session->key, input, sizeof input, frame + TAG_AT, SECOC_TAG_BYTES)) {
        return SECOC_BAD_TAG;
    }
    switch (freshness_rx_check(&session->freshness, counter)) {
        case FRESHNESS_OK:
            freshness_rx_accept(&session->freshness, counter);
            return SECOC_OK;
        case FRESHNESS_STALE:
            return SECOC_STALE;
        default:
            return SECOC_TOO_FAR;
    }
}

secoc_verdict_t secoc_rx_verify(secoc_rx_t *rx, secoc_message_t message,
                                const uint8_t frame[SECOC_FRAME_BYTES])
{
    secoc_verdict_t verdict;

    if (!rx->current.key.ready) {
        return SECOC_NO_SESSION;
    }
    verdict = verify(&rx->current, message, frame);
    if (rx->previous.key.ready) {
        if (verdict == SECOC_OK) {
            clear_session(&rx->previous); /* The sender has changed over */
        } else if (verdict == SECOC_BAD_TAG) {
            verdict = verify(&rx->previous, message, frame);
        }
    }
    return verdict;
}

const char *secoc_verdict_name(secoc_verdict_t verdict)
{
    static const char *const NAMES[] = {"OK", "BAD_TAG", "STALE", "TOO_FAR", "NO_SESSION"};

    return NAMES[verdict];
}
