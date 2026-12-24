/* SHA-256 and HKDF-SHA-256 (RFC 5869) on the hardware HASH block.
 * Not reentrant: call from the main loop only. All functions return false, with an all-zero
 * output, if the hardware fails or an argument is out of range. */
#ifndef KDF_H
#define KDF_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define KDF_HASH_BYTES 32U
#define KDF_MAX_PARTS  4U
#define KDF_MAX_OUTPUT (255U * KDF_HASH_BYTES)

/* A message given in pieces, hashed as if they were joined. data may be NULL if len is 0. */
typedef struct {
    const void *data;
    size_t len;
} kdf_part_t;

__attribute__((warn_unused_result)) bool kdf_sha256(const kdf_part_t *parts, size_t count,
                                                    uint8_t digest[KDF_HASH_BYTES]);

/* HKDF-Extract. An empty salt means 32 zero bytes, as in the RFC. */
__attribute__((warn_unused_result)) bool kdf_extract(const uint8_t *salt, size_t salt_len,
                                                     const kdf_part_t *ikm, size_t ikm_count,
                                                     uint8_t prk[KDF_HASH_BYTES]);

/* HKDF-Expand. */
__attribute__((warn_unused_result)) bool kdf_expand(const uint8_t prk[KDF_HASH_BYTES],
                                                    const kdf_part_t *info, size_t info_count,
                                                    uint8_t *okm, size_t okm_len);

/* Extract, then expand. */
__attribute__((warn_unused_result)) bool kdf_hkdf(const uint8_t *salt, size_t salt_len,
                                                  const kdf_part_t *ikm, size_t ikm_count,
                                                  const kdf_part_t *info, size_t info_count,
                                                  uint8_t *okm, size_t okm_len);

#endif
