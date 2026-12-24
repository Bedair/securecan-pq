/* AES-CMAC (NIST SP 800-38B) over any AES. Only cmac_hw.c and cmac_sw.c include this: they pass
 * their block encryption, which the compiler inlines, so both run exactly the same algorithm. */
#ifndef CMAC_CORE_H
#define CMAC_CORE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "secmem.h"

#define CMAC_KEY_BYTES     32U
#define CMAC_TAG_BYTES     16U
#define CMAC_MIN_TAG_BYTES 8U /* Shorter tags are refused */

/* One AES block; the bytes are in message order. */
typedef union {
    uint32_t words[4];
    uint8_t bytes[16];
} cmac_block_t;

/* Encrypts one block in place; false if the AES failed. */
typedef bool (*cmac_encrypt_t)(const void *aes, cmac_block_t *block);

static inline void cmac_core_xor(cmac_block_t *a, const cmac_block_t *b)
{
    for (size_t i = 0; i < 4U; i++) {
        a->words[i] ^= b->words[i];
    }
}

/* Multiplication by x in GF(2^128), without a branch on the secret bit. */
static inline void cmac_core_double(cmac_block_t *out, const cmac_block_t *in)
{
    uint8_t reduce = (uint8_t)(0x87U & (0U - (uint32_t)(in->bytes[0] >> 7)));

    for (size_t i = 0; i < 15U; i++) {
        out->bytes[i] = (uint8_t)((in->bytes[i] << 1) | (in->bytes[i + 1U] >> 7));
    }
    out->bytes[15] = (uint8_t)((in->bytes[15] << 1) ^ reduce);
}

static inline bool cmac_core_subkeys(cmac_encrypt_t encrypt, const void *aes, cmac_block_t *k1,
                                     cmac_block_t *k2)
{
    cmac_block_t l = {{0}};
    bool ok = encrypt(aes, &l);

    cmac_core_double(k1, &l);
    cmac_core_double(k2, k1);
    secmem_zero(&l, sizeof l);
    return ok;
}

/* Writes the first tag_len bytes of the tag. On failure the tag is all zero. */
static inline bool cmac_core_sign(cmac_encrypt_t encrypt, const void *aes, const cmac_block_t *k1,
                                  const cmac_block_t *k2, const uint8_t *msg, size_t len,
                                  uint8_t *tag, size_t tag_len)
{
    cmac_block_t state = {{0}};
    cmac_block_t block;
    bool ok = true;

    while (ok && len > sizeof block) {
        memcpy(&block, msg, sizeof block);
        cmac_core_xor(&state, &block);
        ok = encrypt(aes, &state);
        msg += sizeof block;
        len -= sizeof block;
    }
    /* Only if every block so far worked: otherwise len may still exceed one block. */
    if (ok) {
        if (len == sizeof block) {
            memcpy(&block, msg, sizeof block);
            cmac_core_xor(&block, k1);
        } else {
            memset(&block, 0, sizeof block);
            if (len > 0U) {
                memcpy(&block, msg, len);
            }
            block.bytes[len] = 0x80U;
            cmac_core_xor(&block, k2);
        }
        cmac_core_xor(&state, &block);
        ok = encrypt(aes, &state);
    }
    if (ok) {
        memcpy(tag, &state, tag_len);
    } else {
        memset(tag, 0, tag_len);
    }
    secmem_zero(&state, sizeof state);
    secmem_zero(&block, sizeof block);
    return ok;
}

static inline bool cmac_core_tag_len_ok(size_t tag_len)
{
    return tag_len >= CMAC_MIN_TAG_BYTES && tag_len <= CMAC_TAG_BYTES;
}

#endif
