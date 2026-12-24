/* Software SHA-256 (FIPS 180-4) and HMAC (RFC 2104) in place of the HASH block, for host tests. */
#if defined(__arm__)
#error "test_only_sha256.c is for host tests only"
#endif
#include "test_only_sha256.h"

#include <string.h>

#include "kdf_port.h"

bool test_only_hash_fails;
bool test_only_hash_holds_secret;

typedef struct {
    uint32_t h[8];
    uint8_t block[64];
    uint64_t len;
} sha256_t;

static uint32_t ror(uint32_t x, uint32_t n)
{
    return (x >> n) | (x << (32U - n));
}

static void compress(sha256_t *s)
{
    static const uint32_t k[64] = {
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1,
        0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
        0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
        0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
        0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
        0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
        0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
        0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    };
    uint32_t w[64];
    uint32_t v[8];

    for (int i = 0; i < 16; i++) {
        const uint8_t *p = s->block + 4 * i;
        w[i] = ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
    }
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = ror(w[i - 15], 7) ^ ror(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = ror(w[i - 2], 17) ^ ror(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    memcpy(v, s->h, sizeof v);
    for (int i = 0; i < 64; i++) {
        uint32_t s1 = ror(v[4], 6) ^ ror(v[4], 11) ^ ror(v[4], 25);
        uint32_t ch = (v[4] & v[5]) ^ (~v[4] & v[6]);
        uint32_t t1 = v[7] + s1 + ch + k[i] + w[i];
        uint32_t s0 = ror(v[0], 2) ^ ror(v[0], 13) ^ ror(v[0], 22);
        uint32_t maj = (v[0] & v[1]) ^ (v[0] & v[2]) ^ (v[1] & v[2]);
        memmove(v + 1, v, 7 * sizeof v[0]);
        v[4] += t1;
        v[0] = t1 + s0 + maj;
    }
    for (int i = 0; i < 8; i++) {
        s->h[i] += v[i];
    }
}

static void start(sha256_t *s)
{
    static const uint32_t h[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                                  0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};

    memcpy(s->h, h, sizeof h);
    s->len = 0;
}

static void update(sha256_t *s, const uint8_t *data, size_t len)
{
    for (size_t i = 0; i < len; i++) {
        s->block[s->len++ % 64U] = data[i];
        if (s->len % 64U == 0U) {
            compress(s);
        }
    }
}

static void finish(sha256_t *s, uint8_t out[32])
{
    uint64_t bits = s->len * 8U;
    uint8_t tail[8];

    update(s, (const uint8_t[]){0x80}, 1U);
    while (s->len % 64U != 56U) {
        update(s, (const uint8_t[]){0}, 1U);
    }
    for (int i = 0; i < 8; i++) {
        tail[i] = (uint8_t)(bits >> (56 - 8 * i));
    }
    update(s, tail, sizeof tail);
    for (int i = 0; i < 32; i++) {
        out[i] = (uint8_t)(s->h[i / 4] >> (24 - 8 * (i % 4)));
    }
}

static void update_parts(sha256_t *s, const kdf_part_t *parts, size_t count)
{
    for (size_t i = 0; i < count; i++) {
        update(s, parts[i].data, parts[i].len);
    }
}

bool hash_port_sha256(const kdf_part_t *parts, size_t count, uint8_t digest[KDF_HASH_BYTES])
{
    sha256_t s;

    start(&s);
    update_parts(&s, parts, count);
    finish(&s, digest);
    test_only_hash_holds_secret = true;
    return !test_only_hash_fails; /* The output is left behind on purpose */
}

bool hash_port_hmac(const uint8_t *key, size_t key_len, const kdf_part_t *parts, size_t count,
                    uint8_t mac[KDF_HASH_BYTES])
{
    uint8_t pad[64] = {0};
    sha256_t s;

    if (key_len > sizeof pad) {
        start(&s);
        update(&s, key, key_len);
        finish(&s, pad);
    } else {
        memcpy(pad, key, key_len);
    }
    for (size_t i = 0; i < sizeof pad; i++) {
        pad[i] ^= 0x36U;
    }
    start(&s);
    update(&s, pad, sizeof pad);
    update_parts(&s, parts, count);
    finish(&s, mac);
    for (size_t i = 0; i < sizeof pad; i++) {
        pad[i] ^= 0x36U ^ 0x5CU;
    }
    start(&s);
    update(&s, pad, sizeof pad);
    update(&s, mac, KDF_HASH_BYTES);
    finish(&s, mac);
    test_only_hash_holds_secret = true;
    return !test_only_hash_fails;
}

void hash_port_clear(void)
{
    test_only_hash_holds_secret = false;
}
