#include "cmac_hw.h"

#include "cmac_hw_port.h"

static bool encrypt(const void *aes, cmac_block_t *block)
{
    (void)aes; /* The key is in the AES block */
    return aes_port_encrypt(block->words);
}

bool cmac_hw_init(cmac_hw_t *ctx, const uint8_t key[CMAC_KEY_BYTES])
{
    for (size_t i = 0; i < 8U; i++) {
        ctx->key[i] = ((uint32_t)key[4U * i] << 24) | ((uint32_t)key[4U * i + 1U] << 16) |
                      ((uint32_t)key[4U * i + 2U] << 8) | key[4U * i + 3U];
    }
    ctx->ready = aes_port_set_key(ctx->key) && cmac_core_subkeys(encrypt, NULL, &ctx->k1, &ctx->k2);
    if (!ctx->ready) {
        cmac_hw_clear(ctx);
    }
    return ctx->ready;
}

/* The key is loaded for every tag, so two contexts can never be mixed up. */
bool cmac_hw_sign(const cmac_hw_t *ctx, const void *msg, size_t len, uint8_t *tag, size_t tag_len)
{
    if (!cmac_core_tag_len_ok(tag_len)) {
        return false;
    }
    if (!ctx->ready || !aes_port_set_key(ctx->key)) {
        memset(tag, 0, tag_len);
        return false;
    }
    return cmac_core_sign(encrypt, NULL, &ctx->k1, &ctx->k2, msg, len, tag, tag_len);
}

bool cmac_hw_verify(const cmac_hw_t *ctx, const void *msg, size_t len, const uint8_t *tag,
                    size_t tag_len)
{
    uint8_t expected[CMAC_TAG_BYTES];
    bool ok = cmac_hw_sign(ctx, msg, len, expected, tag_len) && secmem_equal(expected, tag, tag_len);

    secmem_zero(expected, sizeof expected);
    return ok;
}

void cmac_hw_clear(cmac_hw_t *ctx)
{
    secmem_zero(ctx, sizeof *ctx);
    aes_port_clear();
}
