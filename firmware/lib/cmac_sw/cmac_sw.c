#include "cmac_sw.h"

static bool encrypt(const void *aes, cmac_block_t *block)
{
    aes256_sw_encrypt(aes, block->bytes);
    return true;
}

bool cmac_sw_init(cmac_sw_t *ctx, const uint8_t key[CMAC_KEY_BYTES])
{
    aes256_sw_init(&ctx->aes, key);
    ctx->ready = cmac_core_subkeys(encrypt, &ctx->aes, &ctx->k1, &ctx->k2);
    return ctx->ready;
}

bool cmac_sw_sign(const cmac_sw_t *ctx, const void *msg, size_t len, uint8_t *tag, size_t tag_len)
{
    if (!cmac_core_tag_len_ok(tag_len)) {
        return false;
    }
    if (!ctx->ready) {
        memset(tag, 0, tag_len);
        return false;
    }
    return cmac_core_sign(encrypt, &ctx->aes, &ctx->k1, &ctx->k2, msg, len, tag, tag_len);
}

bool cmac_sw_verify(const cmac_sw_t *ctx, const void *msg, size_t len, const uint8_t *tag,
                    size_t tag_len)
{
    uint8_t expected[CMAC_TAG_BYTES];
    bool ok = cmac_sw_sign(ctx, msg, len, expected, tag_len) && secmem_equal(expected, tag, tag_len);

    secmem_zero(expected, sizeof expected);
    return ok;
}

void cmac_sw_clear(cmac_sw_t *ctx)
{
    secmem_zero(ctx, sizeof *ctx);
}
