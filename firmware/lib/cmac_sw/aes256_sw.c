#include "aes256_sw.h"

#include "aes256_tables.h"

#define ROUNDS 14U

static uint32_t load_be(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

static uint32_t ror(uint32_t x, uint32_t n)
{
    return (x >> n) | (x << (32U - n));
}

static uint32_t sub_word(uint32_t x)
{
    return ((uint32_t)SBOX[x >> 24] << 24) | ((uint32_t)SBOX[(x >> 16) & 0xFFU] << 16) |
           ((uint32_t)SBOX[(x >> 8) & 0xFFU] << 8) | SBOX[x & 0xFFU];
}

void aes256_sw_init(aes256_sw_t *aes, const uint8_t key[32])
{
    uint32_t *w = aes->round_keys;
    uint32_t rcon = 0x01000000U;

    for (uint32_t i = 0; i < 8U; i++) {
        w[i] = load_be(key + 4U * i);
    }
    for (uint32_t i = 8U; i < 60U; i++) {
        uint32_t t = w[i - 1U];

        if (i % 8U == 0U) {
            t = sub_word(ror(t, 24U)) ^ rcon;
            rcon <<= 1;
        } else if (i % 8U == 4U) {
            t = sub_word(t);
        }
        w[i] = w[i - 8U] ^ t;
    }
}

/* One output column of a full round. */
static inline uint32_t round_column(uint32_t a, uint32_t b, uint32_t c, uint32_t d, uint32_t key)
{
    return TE[a >> 24] ^ ror(TE[(b >> 16) & 0xFFU], 8U) ^ ror(TE[(c >> 8) & 0xFFU], 16U) ^
           ror(TE[d & 0xFFU], 24U) ^ key;
}

/* The last round has no MixColumns. */
static inline uint32_t last_column(uint32_t a, uint32_t b, uint32_t c, uint32_t d, uint32_t key)
{
    return sub_word((a & 0xFF000000U) | (b & 0x00FF0000U) | (c & 0x0000FF00U) | (d & 0xFFU)) ^ key;
}

void aes256_sw_encrypt(const aes256_sw_t *aes, uint8_t block[16])
{
    const uint32_t *k = aes->round_keys;
    uint32_t s0 = load_be(block) ^ k[0];
    uint32_t s1 = load_be(block + 4) ^ k[1];
    uint32_t s2 = load_be(block + 8) ^ k[2];
    uint32_t s3 = load_be(block + 12) ^ k[3];
    uint32_t out[4];

    for (uint32_t round = 1; round < ROUNDS; round++) {
        k += 4;
        uint32_t t0 = round_column(s0, s1, s2, s3, k[0]);
        uint32_t t1 = round_column(s1, s2, s3, s0, k[1]);
        uint32_t t2 = round_column(s2, s3, s0, s1, k[2]);
        uint32_t t3 = round_column(s3, s0, s1, s2, k[3]);
        s0 = t0;
        s1 = t1;
        s2 = t2;
        s3 = t3;
    }
    k += 4;
    out[0] = last_column(s0, s1, s2, s3, k[0]);
    out[1] = last_column(s1, s2, s3, s0, k[1]);
    out[2] = last_column(s2, s3, s0, s1, k[2]);
    out[3] = last_column(s3, s0, s1, s2, k[3]);
    for (uint32_t i = 0; i < 16U; i++) {
        block[i] = (uint8_t)(out[i / 4U] >> (24U - 8U * (i % 4U)));
    }
}
