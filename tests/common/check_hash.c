#include "crypto_checks.h"

#include <string.h>

#include "kdf.h"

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

static void sha256_message(check_result_t *r, const char *message, size_t len,
                           const uint8_t expected[KDF_HASH_BYTES])
{
    uint8_t digest[KDF_HASH_BYTES];

    for (size_t a = 0; a <= len; a++) {
        for (size_t b = a; b <= len; b++) {
            const kdf_part_t parts[] = {{message, a}, {message + a, b - a}, {message + b, len - b}};

            memset(digest, 0, sizeof digest);
            check_add(r, kdf_sha256(parts, 3U, digest) &&
                             memcmp(digest, expected, sizeof digest) == 0);
        }
    }
}

check_result_t check_sha256(void)
{
    check_result_t r = {0};

    sha256_message(&r, sha256_message_1, sizeof sha256_message_1 - 1U, sha256_digest_1);
    sha256_message(&r, sha256_message_2, sizeof sha256_message_2 - 1U, sha256_digest_2);
    return r;
}

check_result_t check_hkdf(void)
{
    check_result_t r = {0};

    for (size_t i = 0; i < sizeof hkdf_vectors / sizeof hkdf_vectors[0]; i++) {
        size_t half = hkdf_vectors[i].ikm_len / 2U;
        size_t info_cut = hkdf_vectors[i].info_len / 3U;
        const kdf_part_t ikm[] = {{hkdf_vectors[i].ikm, half},
                                  {hkdf_vectors[i].ikm + half, hkdf_vectors[i].ikm_len - half}};
        const kdf_part_t info[] = {{hkdf_vectors[i].info, info_cut},
                                   {hkdf_vectors[i].info + info_cut,
                                    hkdf_vectors[i].info_len - info_cut}};
        uint8_t prk[KDF_HASH_BYTES] = {0};
        uint8_t okm[96] = {0};

        check_add(&r, kdf_extract(hkdf_vectors[i].salt, hkdf_vectors[i].salt_len, ikm, 2U, prk) &&
                          memcmp(prk, hkdf_vectors[i].prk, sizeof prk) == 0);
        check_add(&r, kdf_hkdf(hkdf_vectors[i].salt, hkdf_vectors[i].salt_len, ikm, 2U, info, 2U,
                               okm, hkdf_vectors[i].okm_len) &&
                          memcmp(okm, hkdf_vectors[i].okm, hkdf_vectors[i].okm_len) == 0 &&
                          all_zero(okm + hkdf_vectors[i].okm_len,
                                   sizeof okm - hkdf_vectors[i].okm_len));
    }

    /* Too many info parts: refused, output cleared. */
    const kdf_part_t info[KDF_MAX_PARTS + 1U] = {{NULL, 0U}};
    uint8_t okm[KDF_HASH_BYTES];
    memset(okm, 0xA5, sizeof okm);
    check_add(&r, !kdf_expand(hkdf1_prk, info, KDF_MAX_PARTS + 1U, okm, sizeof okm) &&
                      all_zero(okm, sizeof okm));
    return r;
}
