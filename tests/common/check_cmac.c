#include "crypto_checks.h"

#include <string.h>

#include "cmac_hw.h"
#include "cmac_sw.h"

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-const-variable" /* Each file uses its half */
#pragma GCC diagnostic ignored "-Wunused-variable"
#include "crypto_vectors.h"
#pragma GCC diagnostic pop

static bool all_zero(const uint8_t *data, size_t len)
{
    uint8_t acc = 0;

    for (size_t i = 0; i < len; i++) {
        acc |= data[i];
    }
    return acc == 0U;
}

/* One set of checks for both implementations. */

typedef struct {
    bool (*init)(void *ctx, const uint8_t *key);
    bool (*sign)(const void *ctx, const void *msg, size_t len, uint8_t *tag, size_t tag_len);
    bool (*verify)(const void *ctx, const void *msg, size_t len, const uint8_t *tag,
                   size_t tag_len);
    void (*clear)(void *ctx);
} cmac_ops_t;

#define CMAC_OPS(name)                                                                            \
    static bool name##_init_(void *ctx, const uint8_t *key) { return name##_init(ctx, key); }     \
    static bool name##_sign_(const void *ctx, const void *msg, size_t len, uint8_t *tag,          \
                             size_t tag_len)                                                      \
    {                                                                                             \
        return name##_sign(ctx, msg, len, tag, tag_len);                                          \
    }                                                                                             \
    static bool name##_verify_(const void *ctx, const void *msg, size_t len, const uint8_t *tag,  \
                               size_t tag_len)                                                    \
    {                                                                                             \
        return name##_verify(ctx, msg, len, tag, tag_len);                                        \
    }                                                                                             \
    static void name##_clear_(void *ctx) { name##_clear(ctx); }                                   \
    static const cmac_ops_t name##_ops = {name##_init_, name##_sign_, name##_verify_, name##_clear_}

CMAC_OPS(cmac_hw);
CMAC_OPS(cmac_sw);

static check_result_t check_cmac(const cmac_ops_t *ops, void *ctx)
{
    check_result_t r = {0};
    uint8_t tag[CMAC_TAG_BYTES];
    uint8_t msg[sizeof cmac_message];

    check_add(&r, ops->init(ctx, cmac_key));
    for (size_t i = 0; i < sizeof cmac_vectors / sizeof cmac_vectors[0]; i++) {
        const uint8_t *expected = cmac_vectors[i].tag;
        size_t len = cmac_vectors[i].len;

        memcpy(msg, cmac_message, sizeof msg);
        memset(tag, 0, sizeof tag);
        check_add(&r, ops->sign(ctx, msg, len, tag, 16U) && memcmp(tag, expected, 16U) == 0);
        check_add(&r, ops->verify(ctx, msg, len, expected, 16U));

        /* Truncated to 64 bits, as on the bus: the leftmost bytes, and nothing written after. */
        memset(tag, 0xA5, sizeof tag);
        check_add(&r, ops->sign(ctx, msg, len, tag, 8U) && memcmp(tag, expected, 8U) == 0 &&
                          tag[8] == 0xA5U);
        check_add(&r, ops->verify(ctx, msg, len, expected, 8U));

        /* Any flipped tag bit is rejected. */
        bool rejected = true;
        for (size_t bit = 0; bit < 64U; bit++) {
            memcpy(tag, expected, sizeof tag);
            tag[bit / 8U] ^= (uint8_t)(1U << (bit % 8U));
            rejected = rejected && !ops->verify(ctx, msg, len, tag, 8U);
        }
        check_add(&r, rejected);

        /* So is any flipped message bit, and a shorter message. */
        rejected = true;
        for (size_t bit = 0; bit < 8U * len; bit++) {
            msg[bit / 8U] ^= (uint8_t)(1U << (bit % 8U));
            rejected = rejected && !ops->verify(ctx, msg, len, expected, 8U);
            msg[bit / 8U] ^= (uint8_t)(1U << (bit % 8U));
        }
        check_add(&r, rejected && (len == 0U || !ops->verify(ctx, msg, len - 1U, expected, 8U)));
    }

    /* Tag lengths outside 8 to 16 bytes are refused. */
    check_add(&r, !ops->sign(ctx, msg, 16U, tag, 7U) && !ops->sign(ctx, msg, 16U, tag, 17U));
    check_add(&r, !ops->verify(ctx, msg, 16U, cmac_vectors[1].tag, 7U) &&
                      !ops->verify(ctx, msg, 16U, cmac_vectors[1].tag, 0U));

    /* A cleared context gives no tag and accepts none, not even the all-zero one. */
    ops->clear(ctx);
    memset(tag, 0xA5, sizeof tag);
    check_add(&r, !ops->sign(ctx, msg, 16U, tag, 16U) && all_zero(tag, sizeof tag));
    check_add(&r, !ops->verify(ctx, msg, 16U, tag, 16U));
    return r;
}

check_result_t check_cmac_hw(void)
{
    cmac_hw_t ctx;

    return check_cmac(&cmac_hw_ops, &ctx);
}

check_result_t check_cmac_sw(void)
{
    cmac_sw_t ctx;

    return check_cmac(&cmac_sw_ops, &ctx);
}

check_result_t check_cmac_match(void)
{
    check_result_t r = {0};
    cmac_hw_t hw[2];
    cmac_sw_t sw[2];
    uint8_t buffer[68];
    uint8_t a[CMAC_TAG_BYTES];
    uint8_t b[CMAC_TAG_BYTES];

    /* Two keys in turn: a tag must never be made with the other context's key. */
    bool ready = cmac_hw_init(&hw[0], cmac_key) && cmac_hw_init(&hw[1], cmac_message) &&
                 cmac_sw_init(&sw[0], cmac_key) && cmac_sw_init(&sw[1], cmac_message);
    check_add(&r, ready);
    for (size_t len = 0; ready && len <= 64U; len++) {
        for (size_t offset = 0; offset < 4U; offset++) {
            size_t k = (len + offset) % 2U;

            memcpy(buffer + offset, cmac_message, len);
            check_add(&r, cmac_hw_sign(&hw[k], buffer + offset, len, a, sizeof a) &&
                              cmac_sw_sign(&sw[k], buffer + offset, len, b, sizeof b) &&
                              memcmp(a, b, sizeof a) == 0);
        }
    }
    for (size_t k = 0; k < 2U; k++) {
        cmac_hw_clear(&hw[k]);
        cmac_sw_clear(&sw[k]);
    }
    return r;
}
