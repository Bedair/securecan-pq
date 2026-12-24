#include "kdf.h"

#include <string.h>

#include "kdf_port.h"
#include "secmem.h"

/* The digest can be a key, so nothing of it may stay in the hardware or in a failed output. */
static bool finish(bool ok, uint8_t *out, size_t len)
{
    hash_port_clear();
    if (!ok) {
        secmem_zero(out, len);
    }
    return ok;
}

bool kdf_sha256(const kdf_part_t *parts, size_t count, uint8_t digest[KDF_HASH_BYTES])
{
    return finish(hash_port_sha256(parts, count, digest), digest, KDF_HASH_BYTES);
}

bool kdf_extract(const uint8_t *salt, size_t salt_len, const kdf_part_t *ikm, size_t ikm_count,
                 uint8_t prk[KDF_HASH_BYTES])
{
    static const uint8_t no_salt[KDF_HASH_BYTES];

    if (salt_len == 0U) {
        salt = no_salt;
        salt_len = sizeof no_salt;
    }
    return finish(hash_port_hmac(salt, salt_len, ikm, ikm_count, prk), prk, KDF_HASH_BYTES);
}

bool kdf_expand(const uint8_t prk[KDF_HASH_BYTES], const kdf_part_t *info, size_t info_count,
                uint8_t *okm, size_t okm_len)
{
    uint8_t t[KDF_HASH_BYTES];
    uint8_t counter = 0;
    kdf_part_t parts[KDF_MAX_PARTS + 2U];
    size_t done = 0;
    bool ok = okm_len <= KDF_MAX_OUTPUT && info_count <= KDF_MAX_PARTS;

    if (ok) {
        parts[0] = (kdf_part_t){t, 0U}; /* T(0) is empty */
        for (size_t i = 0; i < info_count; i++) {
            parts[1U + i] = info[i];
        }
        parts[1U + info_count] = (kdf_part_t){&counter, 1U};
    }
    while (ok && done < okm_len) {
        size_t n = okm_len - done < sizeof t ? okm_len - done : sizeof t;

        counter++;
        ok = hash_port_hmac(prk, KDF_HASH_BYTES, parts, info_count + 2U, t);
        if (ok) {
            memcpy(okm + done, t, n);
            done += n;
            parts[0].len = sizeof t;
        }
    }
    secmem_zero(t, sizeof t);
    return finish(ok, okm, okm_len);
}

bool kdf_hkdf(const uint8_t *salt, size_t salt_len, const kdf_part_t *ikm, size_t ikm_count,
              const kdf_part_t *info, size_t info_count, uint8_t *okm, size_t okm_len)
{
    uint8_t prk[KDF_HASH_BYTES];
    bool ok = kdf_extract(salt, salt_len, ikm, ikm_count, prk);

    if (ok) {
        ok = kdf_expand(prk, info, info_count, okm, okm_len);
    } else {
        secmem_zero(okm, okm_len);
    }
    secmem_zero(prk, sizeof prk);
    return ok;
}
