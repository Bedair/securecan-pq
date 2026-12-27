#include "sha256_sw.h"

#include <string.h>

static const uint32_t K[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
};

static inline uint32_t ror(uint32_t x, uint32_t n)
{
    return (x >> n) | (x << (32U - n));
}

/* One round. Instead of moving the eight variables along, the caller names them in rotated order. */
#define ROUND(a, b, c, d, e, f, g, h, k, w)                                                       \
    do {                                                                                          \
        uint32_t t = (h) + (ror(e, 6) ^ ror(e, 11) ^ ror(e, 25)) + ((g) ^ ((e) & ((f) ^ (g)))) + (k) + (w); \
        (d) += t;                                                                                 \
        (h) = t + (ror(a, 2) ^ ror(a, 13) ^ ror(a, 22)) + (((a) & (b)) | ((c) & ((a) | (b))));     \
    } while (0)

static uint32_t next_w(uint32_t w[16], uint32_t i)
{
    uint32_t w15 = w[(i + 1U) & 15U];
    uint32_t w2 = w[(i + 14U) & 15U];

    w[i & 15U] += (ror(w15, 7) ^ ror(w15, 18) ^ (w15 >> 3)) + w[(i + 9U) & 15U] +
                  (ror(w2, 17) ^ ror(w2, 19) ^ (w2 >> 10));
    return w[i & 15U];
}

static void compress(uint32_t state[8], const uint8_t block[64])
{
    uint32_t w[16];
    uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
    uint32_t e = state[4], f = state[5], g = state[6], h = state[7];

    for (uint32_t i = 0; i < 16U; i++) {
        const uint8_t *p = block + 4U * i;

        w[i] = ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
    }
#define W(n) (i == 0U ? w[n] : next_w(w, i + (n)))
    for (uint32_t i = 0; i < 64U; i += 16U) {
        for (uint32_t n = 0; n < 16U; n += 8U) {
            ROUND(a, b, c, d, e, f, g, h, K[i + n + 0U], W(n + 0U));
            ROUND(h, a, b, c, d, e, f, g, K[i + n + 1U], W(n + 1U));
            ROUND(g, h, a, b, c, d, e, f, K[i + n + 2U], W(n + 2U));
            ROUND(f, g, h, a, b, c, d, e, K[i + n + 3U], W(n + 3U));
            ROUND(e, f, g, h, a, b, c, d, K[i + n + 4U], W(n + 4U));
            ROUND(d, e, f, g, h, a, b, c, K[i + n + 5U], W(n + 5U));
            ROUND(c, d, e, f, g, h, a, b, K[i + n + 6U], W(n + 6U));
            ROUND(b, c, d, e, f, g, h, a, K[i + n + 7U], W(n + 7U));
        }
    }
#undef W
    state[0] += a;
    state[1] += b;
    state[2] += c;
    state[3] += d;
    state[4] += e;
    state[5] += f;
    state[6] += g;
    state[7] += h;
}

void sha256_sw_start(sha256_sw_t *s)
{
    static const uint32_t H[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                                  0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};

    memcpy(s->h, H, sizeof H);
    s->used = 0;
    s->len = 0;
}

void sha256_sw_update(sha256_sw_t *s, const void *data, size_t len)
{
    const uint8_t *from = data;

    s->len += len;
    while (len > 0U) {
        size_t n = sizeof s->block - s->used < len ? sizeof s->block - s->used : len;

        memcpy(s->block + s->used, from, n);
        s->used += n;
        from += n;
        len -= n;
        if (s->used == sizeof s->block) {
            compress(s->h, s->block);
            s->used = 0;
        }
    }
}

void sha256_sw_finish(sha256_sw_t *s, uint8_t digest[KDF_HASH_BYTES])
{
    uint64_t bits = s->len * 8U;

    s->block[s->used++] = 0x80U;
    if (s->used > 56U) {
        memset(s->block + s->used, 0, sizeof s->block - s->used);
        compress(s->h, s->block);
        s->used = 0;
    }
    memset(s->block + s->used, 0, 56U - s->used);
    for (uint32_t i = 0; i < 8U; i++) {
        s->block[56U + i] = (uint8_t)(bits >> (56U - 8U * i));
    }
    compress(s->h, s->block);
    for (uint32_t i = 0; i < KDF_HASH_BYTES; i++) {
        digest[i] = (uint8_t)(s->h[i / 4U] >> (24U - 8U * (i % 4U)));
    }
}

bool sha256_sw(const kdf_part_t *parts, size_t count, uint8_t digest[KDF_HASH_BYTES])
{
    sha256_sw_t s;

    sha256_sw_start(&s);
    for (size_t i = 0; i < count; i++) {
        if (parts[i].len > 0U) {
            sha256_sw_update(&s, parts[i].data, parts[i].len);
        }
    }
    sha256_sw_finish(&s, digest);
    return true;
}
