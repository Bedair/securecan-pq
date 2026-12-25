/* secoc and freshness, over the software AES in place of the AES block. */
#include <string.h>

#include "check.h"
#include "cmac_sw.h"
#include "secoc.h"
#include "test_only_aes.h"

static const uint8_t KEY_1[32] = {1, 2, 3};
static const uint8_t KEY_2[32] = {4, 5, 6};
static const uint8_t KEY_3[32] = {7, 8, 9};
static const uint8_t PAYLOAD[4] = {0x00, 0x02, 0x01, 0x00}; /* Speed 512, brake */

static secoc_key_t key_1;
static secoc_key_t key_2;
static secoc_key_t key_3;
static secoc_rx_t rx;

static void make(const secoc_key_t *key, uint32_t counter, uint8_t frame[16])
{
    CHECK(secoc_sign(key, SECOC_SPEED_CMD, PAYLOAD, counter, frame));
}

static secoc_verdict_t receive(const secoc_key_t *key, uint32_t counter)
{
    uint8_t frame[16];
    make(key, counter, frame);
    return secoc_rx_verify(&rx, SECOC_SPEED_CMD, frame);
}

static void restart(const secoc_key_t *key)
{
    secoc_rx_init(&rx);
    secoc_rx_new_session(&rx, &key->hw);
}

/* The frame, byte by byte as the specification has it, with the MAC from the other CMAC. */
static void test_format(void)
{
    static const uint8_t input[14] = {0x00, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00,
                                      0x02, 0x01, 0x00, 0x44, 0x33, 0x22, 0x11};
    uint8_t frame[16];
    uint8_t tag[16];
    cmac_sw_t sw;

    make(&key_1, 0x11223344U, frame);
    CHECK(memcmp(frame, input + 6, 8) == 0);
    CHECK(cmac_sw_init(&sw, KEY_1) && cmac_sw_sign(&sw, input, sizeof input, tag, 16));
    CHECK(memcmp(frame + 8, tag, 8) == 0);
    CHECK(secoc_counter(frame) == 0x11223344U);
}

static void test_every_bit(void)
{
    uint8_t frame[16];

    restart(&key_1);
    make(&key_1, 5, frame);
    for (uint32_t bit = 0; bit < 128U; bit++) {
        frame[bit / 8U] ^= (uint8_t)(1U << (bit % 8U));
        CHECK(secoc_rx_verify(&rx, SECOC_SPEED_CMD, frame) == SECOC_BAD_TAG);
        frame[bit / 8U] ^= (uint8_t)(1U << (bit % 8U));
    }
    /* Valid on another CAN ID or Data ID only. */
    secoc_message_t other = SECOC_SPEED_CMD;
    other.can_id ^= 1U;
    CHECK(secoc_rx_verify(&rx, other, frame) == SECOC_BAD_TAG);
    other = SECOC_SPEED_CMD;
    other.data_id ^= 0x100U;
    CHECK(secoc_rx_verify(&rx, other, frame) == SECOC_BAD_TAG);
    /* None of this moved the counter. */
    CHECK(secoc_rx_verify(&rx, SECOC_SPEED_CMD, frame) == SECOC_OK);
    CHECK(receive(&key_2, 6) == SECOC_BAD_TAG);
}

static void test_window(void)
{
    restart(&key_1);
    CHECK(receive(&key_1, FRESHNESS_WINDOW) == SECOC_TOO_FAR); /* Nothing accepted yet: 0 to 4095 */
    CHECK(receive(&key_1, FRESHNESS_WINDOW - 1U) == SECOC_OK);
    restart(&key_1);
    CHECK(receive(&key_1, 0) == SECOC_OK);
    CHECK(receive(&key_1, 0) == SECOC_STALE); /* Equal */
    CHECK(receive(&key_1, 1) == SECOC_OK);
    CHECK(receive(&key_1, 100) == SECOC_OK); /* A gap is fine */
    CHECK(receive(&key_1, 99) == SECOC_STALE);
    CHECK(receive(&key_1, 0) == SECOC_STALE);
    CHECK(receive(&key_1, 100U + 4097U) == SECOC_TOO_FAR);
    CHECK(receive(&key_1, UINT32_MAX) == SECOC_TOO_FAR);
    CHECK(receive(&key_1, 100U + 4096U) == SECOC_OK); /* TOO_FAR did not move the window */
    CHECK(receive(&key_1, 100U + 4097U) == SECOC_OK);
}

static void test_limit(void)
{
    freshness_rx_t fresh = {.next = FRESHNESS_LIMIT - 1U};
    freshness_tx_t tx;
    uint32_t counter;

    CHECK(freshness_rx_check(&fresh, FRESHNESS_LIMIT - 1U) == FRESHNESS_OK);
    CHECK(freshness_rx_check(&fresh, FRESHNESS_LIMIT) == FRESHNESS_TOO_FAR);

    freshness_tx_init(&tx, 5, 8); /* Lowered limits */
    for (uint32_t i = 0; i < 8U; i++) {
        CHECK(freshness_tx_needs_rekey(&tx) == (i >= 5U));
        CHECK(freshness_tx_peek(&tx, &counter) && counter == i);
        CHECK(freshness_tx_peek(&tx, &counter) && counter == i); /* Not sent yet: the same again */
        freshness_tx_used(&tx);
    }
    CHECK(!freshness_tx_peek(&tx, &counter));
    CHECK(freshness_tx_needs_rekey(&tx));
    freshness_tx_init(&tx, FRESHNESS_REKEY_AT, FRESHNESS_LIMIT);
    CHECK(freshness_tx_peek(&tx, &counter) && counter == 0U && !freshness_tx_needs_rekey(&tx));
    tx.next = FRESHNESS_LIMIT;
    CHECK(!freshness_tx_peek(&tx, &counter));
}

static bool cleared(const secoc_session_t *s)
{
    static const secoc_session_t zero;
    return memcmp(s, &zero, sizeof zero) == 0;
}

static void test_sessions(void)
{
    secoc_rx_init(&rx);
    CHECK(receive(&key_1, 0) == SECOC_NO_SESSION);

    /* Rekey: the old session goes on until the new one is used, with its own counter. */
    secoc_rx_new_session(&rx, &key_1.hw);
    CHECK(receive(&key_1, 0) == SECOC_OK && receive(&key_1, 1) == SECOC_OK);
    secoc_rx_new_session(&rx, &key_2.hw);
    CHECK(receive(&key_1, 1) == SECOC_STALE); /* No replay in between */
    CHECK(receive(&key_1, 2) == SECOC_OK);
    CHECK(receive(&key_3, 3) == SECOC_BAD_TAG);
    CHECK(receive(&key_2, 0) == SECOC_OK);
    CHECK(cleared(&rx.previous));
    CHECK(receive(&key_1, 3) == SECOC_BAD_TAG); /* Over */
    CHECK(receive(&key_2, 1) == SECOC_OK);

    /* A rejected frame of the new session does not end the old one. */
    restart(&key_1);
    CHECK(receive(&key_1, 0) == SECOC_OK);
    secoc_rx_new_session(&rx, &key_2.hw);
    CHECK(receive(&key_2, 5000) == SECOC_TOO_FAR && receive(&key_1, 1) == SECOC_OK);

    /* The sender never learned of key 2 (its confirmation was lost): key 1 stays until key 3. */
    secoc_rx_new_session(&rx, &key_3.hw);
    CHECK(receive(&key_1, 2) == SECOC_OK);
    CHECK(receive(&key_2, 0) == SECOC_BAD_TAG);
    CHECK(receive(&key_3, 0) == SECOC_OK);
    CHECK(receive(&key_1, 3) == SECOC_BAD_TAG);

    secoc_rx_new_session(&rx, &key_1.hw);
    secoc_rx_clear(&rx);
    CHECK(cleared(&rx.current) && cleared(&rx.previous));
    CHECK(receive(&key_3, 1) == SECOC_NO_SESSION && receive(&key_1, 0) == SECOC_NO_SESSION);
}

static void test_aes_fault(void)
{
    static const uint8_t zero[16];
    uint8_t frame[16];

    memset(frame, 0xFF, sizeof frame);
    test_only_aes_blocks_until_fault = 0;
    CHECK(!secoc_sign(&key_1, SECOC_SPEED_CMD, PAYLOAD, 0, frame));
    CHECK(memcmp(frame, zero, sizeof zero) == 0);
    test_only_aes_blocks_until_fault = UINT32_MAX;
    restart(&key_1);
    make(&key_1, 0, frame);
    test_only_aes_blocks_until_fault = 0;
    CHECK(secoc_rx_verify(&rx, SECOC_SPEED_CMD, frame) == SECOC_BAD_TAG);
    memset(frame + 8, 0, 8); /* The tag a failed CMAC leaves behind */
    CHECK(secoc_rx_verify(&rx, SECOC_SPEED_CMD, frame) == SECOC_BAD_TAG);
    test_only_aes_blocks_until_fault = UINT32_MAX;
}

static void make_key(secoc_key_t *key, const uint8_t bytes[32])
{
    cmac_hw_t session;

    CHECK(cmac_hw_init(&session, bytes) && secoc_key_init(key, &session));
}

/* Either engine accepts the other's frames, and rejects the same ones. */
static void test_engines(void)
{
    uint8_t hw[16];
    uint8_t sw[16];
    cmac_hw_t none = {0};
    secoc_key_t empty;

    CHECK(!secoc_uses_software());
    make(&key_1, 7, hw);
    secoc_use_software(true);
    CHECK(secoc_uses_software());
    make(&key_1, 7, sw);
    CHECK(memcmp(hw, sw, sizeof hw) == 0);
    test_only_aes_blocks_until_fault = 0; /* The AES block is not used */
    restart(&key_1);
    CHECK(secoc_rx_verify(&rx, SECOC_SPEED_CMD, hw) == SECOC_OK);
    test_only_aes_blocks_until_fault = UINT32_MAX;
    test_format();
    test_every_bit();
    test_window();
    test_sessions();
    secoc_use_software(false);
    restart(&key_1);
    CHECK(secoc_rx_verify(&rx, SECOC_SPEED_CMD, sw) == SECOC_OK);

    CHECK(!secoc_key_init(&empty, &none));
    CHECK(!secoc_sign(&empty, SECOC_SPEED_CMD, PAYLOAD, 0, hw));
    secoc_use_software(true);
    CHECK(!secoc_sign(&empty, SECOC_SPEED_CMD, PAYLOAD, 0, hw));
    secoc_use_software(false);
}

int main(void)
{
    make_key(&key_1, KEY_1);
    make_key(&key_2, KEY_2);
    make_key(&key_3, KEY_3);
    test_format();
    test_every_bit();
    test_window();
    test_limit();
    test_sessions();
    test_aes_fault();
    test_engines();
    return 0;
}
