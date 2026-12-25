#include "secoc.h"

#include <string.h>

#include "secmem.h"

#define COUNTER_AT SECOC_PAYLOAD_BYTES
#define TAG_AT     (SECOC_PAYLOAD_BYTES + 4U)
#define INPUT_LEN  (4U + 2U + TAG_AT)

_Static_assert(TAG_AT + SECOC_TAG_BYTES == SECOC_FRAME_BYTES, "frame layout");

static bool use_software;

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

bool secoc_key_init(secoc_key_t *key, const cmac_hw_t *session)
{
    uint8_t bytes[CMAC_KEY_BYTES];
    bool ok;

    for (size_t i = 0; i < sizeof bytes; i++) {
        bytes[i] = (uint8_t)(session->key[i / 4U] >> (24U - 8U * (i % 4U)));
    }
    key->hw = *session;
    ok = cmac_sw_init(&key->sw, bytes) && session->ready;
    secmem_zero(bytes, sizeof bytes);
    if (!ok) {
        secoc_key_clear(key);
    }
    return ok;
}

void secoc_key_clear(secoc_key_t *key)
{
    if (key->hw.ready) {
        cmac_hw_clear(&key->hw); /* Also clears the AES block */
    }
    secmem_zero(key, sizeof *key);
}

void secoc_use_software(bool software)
{
    use_software = software;
}

bool secoc_uses_software(void)
{
    return use_software;
}

bool secoc_sign(const secoc_key_t *key, secoc_message_t message,
                const uint8_t payload[SECOC_PAYLOAD_BYTES], uint32_t counter,
                uint8_t frame[SECOC_FRAME_BYTES])
{
    uint8_t input[INPUT_LEN];
    bool ok;

    memcpy(frame, payload, SECOC_PAYLOAD_BYTES);
    put_le(frame + COUNTER_AT, counter, 4U);
    mac_input(message, frame, input);
    ok = use_software
             ? cmac_sw_sign(&key->sw, input, sizeof input, frame + TAG_AT, SECOC_TAG_BYTES)
             : cmac_hw_sign(&key->hw, input, sizeof input, frame + TAG_AT, SECOC_TAG_BYTES);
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
    secoc_key_clear(&session->key);
    freshness_rx_init(&session->freshness);
}

void secoc_rx_init(secoc_rx_t *rx)
{
    memset(rx, 0, sizeof *rx);
}

void secoc_rx_new_session(secoc_rx_t *rx, const cmac_hw_t *session)
{
    /* A previous session is still there only if the sender never used the current one. Then it is the
     * one in use, and stays. */
    if (!rx->previous.key.hw.ready) {
        rx->previous = rx->current;
    }
    (void)secoc_key_init(&rx->current.key, session);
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
    if (!(use_software
              ? cmac_sw_verify(&session->key.sw, input, sizeof input, frame + TAG_AT, SECOC_TAG_BYTES)
              : cmac_hw_verify(&session->key.hw, input, sizeof input, frame + TAG_AT, SECOC_TAG_BYTES))) {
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

    if (!rx->current.key.hw.ready) {
        return SECOC_NO_SESSION;
    }
    verdict = verify(&rx->current, message, frame);
    if (rx->previous.key.hw.ready) {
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
