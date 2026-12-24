/* AES-256-CMAC on the hardware AES block. Same functions as cmac_sw.
 * Not reentrant: there is one AES block, so call it from the main loop only. */
#ifndef CMAC_HW_H
#define CMAC_HW_H

#include "cmac_core.h"

/* One key with its precomputed subkeys. Secret: clear it when the session ends. */
typedef struct {
    uint32_t key[8]; /* As the AES block wants it: big-endian words */
    cmac_block_t k1;
    cmac_block_t k2;
    bool ready;
} cmac_hw_t;

/* Prepares a key. On failure the context stays unusable. */
__attribute__((warn_unused_result)) bool cmac_hw_init(cmac_hw_t *ctx,
                                                     const uint8_t key[CMAC_KEY_BYTES]);

/* Writes the leftmost tag_len (8 to 16) bytes of the tag of msg. Returns false, with an all-zero
 * tag, if the context is not ready or the AES fails. msg may be NULL if len is 0. */
__attribute__((warn_unused_result)) bool cmac_hw_sign(const cmac_hw_t *ctx, const void *msg,
                                                     size_t len, uint8_t *tag, size_t tag_len);

/* True only if tag is the correct tag of msg; compares in constant time. */
__attribute__((warn_unused_result)) bool cmac_hw_verify(const cmac_hw_t *ctx, const void *msg,
                                                       size_t len, const uint8_t *tag,
                                                       size_t tag_len);

void cmac_hw_clear(cmac_hw_t *ctx);

#endif
