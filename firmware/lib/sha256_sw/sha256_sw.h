/* SHA-256 (FIPS 180-4) in portable C. The nodes use the HASH block; this one is for the host tests and for
 * comparing both in the benchmark. */
#ifndef SHA256_SW_H
#define SHA256_SW_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "kdf.h"

typedef struct {
    uint32_t h[8];
    uint8_t block[64];
    size_t used; /* Bytes in block */
    uint64_t len;
} sha256_sw_t;

void sha256_sw_start(sha256_sw_t *s);
void sha256_sw_update(sha256_sw_t *s, const void *data, size_t len);
void sha256_sw_finish(sha256_sw_t *s, uint8_t digest[KDF_HASH_BYTES]);

/* The whole message at once; always true. */
bool sha256_sw(const kdf_part_t *parts, size_t count, uint8_t digest[KDF_HASH_BYTES]);

#endif
