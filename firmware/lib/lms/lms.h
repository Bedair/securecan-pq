/* Checks LMS signatures (RFC 8554), alone or as an HSS signature with one level.
 *
 * Parameters: LMS_SHA256_M32_H5, _H10 and _H15 with LMOTS_SHA256_N32_W4 and _W8. The public key names them; the
 * signature must name the same.
 *
 * One check takes thousands of short hashes, so it runs in steps:
 *
 *   lms_hss_begin(&v, hash, key, message, 2, signature, sizeof signature);
 *   while (lms_step(&v, 100) == LMS_BUSY) { ... other work ... }
 *
 * Everything here is public, so nothing needs to be constant-time or wiped. */
#ifndef LMS_H
#define LMS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "kdf.h"

#define LMS_I_BYTES       16U
#define LMS_KEY_BYTES     (4U + 4U + LMS_I_BYTES + KDF_HASH_BYTES) /* Types, I, T[1] */
#define LMS_HSS_KEY_BYTES (4U + LMS_KEY_BYTES)                     /* Levels first */

#define LMS_SHA256_M32_H5    5U
#define LMS_SHA256_M32_H10   6U
#define LMS_SHA256_M32_H15   7U
#define LMOTS_SHA256_N32_W4  3U
#define LMOTS_SHA256_N32_W8  4U

/* q, LMOTS type, C, y[p], LMS type, path[h] */
#define LMS_SIGNATURE_BYTES(p, h) (4U + 4U + KDF_HASH_BYTES * (1U + (p) + (h)) + 4U)
/* For H15 and W8: 34 chains. The level count comes first. */
#define LMS_HSS_H15_W8_BYTES (4U + LMS_SIGNATURE_BYTES(34U, 15U))

#define LMS_MAX_MESSAGE_PARTS 3U

/* SHA-256 over at most 3 + LMS_MAX_MESSAGE_PARTS parts; digest may be one of them. */
typedef bool (*lms_hash_t)(const kdf_part_t *parts, size_t count, uint8_t digest[KDF_HASH_BYTES]);

typedef enum {
    LMS_BUSY,
    LMS_GOOD,
    LMS_BAD,
    LMS_FAILED /* The hash hardware failed */
} lms_result_t;

typedef struct { /* Private */
    lms_hash_t hash;
    lms_result_t result;
    const uint8_t *key;
    uint8_t *y;           /* Chain values; the end of each chain replaces its start */
    const uint8_t *path;
    uint32_t w;           /* Bits per digit */
    uint32_t chains;
    uint32_t height;
    uint32_t chain;       /* The one being computed */
    uint32_t node;        /* In the tree, once all chains are done; 0 before */
    uint32_t level;
    uint8_t prefix[LMS_I_BYTES + 4U + 2U + 1U]; /* I, q, chain, position in it */
    uint8_t digits[KDF_HASH_BYTES + 2U];        /* Message hash and checksum */
    uint8_t value[KDF_HASH_BYTES];              /* Of the tree node reached */
} lms_verify_t;

/* Starts a check. key is LMS_KEY_BYTES long; key and signature must stay valid until the end, the message
 * only during this call. The check OVERWRITES the signature. */
void lms_begin(lms_verify_t *v, lms_hash_t hash, const uint8_t *key, const kdf_part_t *message,
               size_t message_parts, uint8_t *signature, size_t signature_len);

/* The same for a key of LMS_HSS_KEY_BYTES with one level. */
void lms_hss_begin(lms_verify_t *v, lms_hash_t hash, const uint8_t *key, const kdf_part_t *message,
                   size_t message_parts, uint8_t *signature, size_t signature_len);

/* Goes on with at most max_hashes (at least 1) short hashes. */
lms_result_t lms_step(lms_verify_t *v, uint32_t max_hashes);

#endif
