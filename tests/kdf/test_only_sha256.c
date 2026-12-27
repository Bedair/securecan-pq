/* Software SHA-256 (FIPS 180-4) and HMAC (RFC 2104) in place of the HASH block, for host tests. */
#if defined(__arm__)
#error "test_only_sha256.c is for host tests only"
#endif
#include "test_only_sha256.h"

#include <string.h>

#include "kdf_port.h"
#include "sha256_sw.h"

bool test_only_hash_fails;
bool test_only_hash_holds_secret;

static void update_parts(sha256_sw_t *s, const kdf_part_t *parts, size_t count)
{
    for (size_t i = 0; i < count; i++) {
        sha256_sw_update(s, parts[i].data, parts[i].len);
    }
}

bool hash_port_sha256(const kdf_part_t *parts, size_t count, uint8_t digest[KDF_HASH_BYTES])
{
    sha256_sw_t s;

    sha256_sw_start(&s);
    update_parts(&s, parts, count);
    sha256_sw_finish(&s, digest);
    test_only_hash_holds_secret = true;
    return !test_only_hash_fails; /* The output is left behind on purpose */
}

bool hash_port_hmac(const uint8_t *key, size_t key_len, const kdf_part_t *parts, size_t count,
                    uint8_t mac[KDF_HASH_BYTES])
{
    uint8_t pad[64] = {0};
    sha256_sw_t s;

    if (key_len > sizeof pad) {
        sha256_sw_start(&s);
        sha256_sw_update(&s, key, key_len);
        sha256_sw_finish(&s, pad);
    } else {
        memcpy(pad, key, key_len);
    }
    for (size_t i = 0; i < sizeof pad; i++) {
        pad[i] ^= 0x36U;
    }
    sha256_sw_start(&s);
    sha256_sw_update(&s, pad, sizeof pad);
    update_parts(&s, parts, count);
    sha256_sw_finish(&s, mac);
    for (size_t i = 0; i < sizeof pad; i++) {
        pad[i] ^= 0x36U ^ 0x5CU;
    }
    sha256_sw_start(&s);
    sha256_sw_update(&s, pad, sizeof pad);
    sha256_sw_update(&s, mac, KDF_HASH_BYTES);
    sha256_sw_finish(&s, mac);
    test_only_hash_holds_secret = true;
    return !test_only_hash_fails;
}

void hash_port_clear(void)
{
    test_only_hash_holds_secret = false;
}
