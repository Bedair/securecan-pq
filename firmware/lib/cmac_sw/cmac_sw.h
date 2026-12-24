/* AES-256-CMAC in software: the baseline for the benchmark and for host tests. Same functions as
 * cmac_hw. Its table lookups are not constant-time, so the product uses cmac_hw. */
#ifndef CMAC_SW_H
#define CMAC_SW_H

#include "cmac_core.h"
#include "aes256_sw.h"
/* One key with its precomputed subkeys. Secret: clear it when the session ends. */
typedef struct {
    aes256_sw_t aes;
    cmac_block_t k1;
    cmac_block_t k2;
    bool ready;
} cmac_sw_t;

/* Prepares a key. On failure the context stays unusable. */
__attribute__((warn_unused_result)) bool cmac_sw_init(cmac_sw_t *ctx,
                                                     const uint8_t key[CMAC_KEY_BYTES]);

/* Writes the leftmost tag_len (8 to 16) bytes of the tag of msg. Returns false, with an all-zero
 * tag, if the context is not ready or the AES fails. msg may be NULL if len is 0. */
__attribute__((warn_unused_result)) bool cmac_sw_sign(const cmac_sw_t *ctx, const void *msg,
                                                     size_t len, uint8_t *tag, size_t tag_len);

/* True only if tag is the correct tag of msg; compares in constant time. */
__attribute__((warn_unused_result)) bool cmac_sw_verify(const cmac_sw_t *ctx, const void *msg,
                                                       size_t len, const uint8_t *tag,
                                                       size_t tag_len);

void cmac_sw_clear(cmac_sw_t *ctx);

#endif
