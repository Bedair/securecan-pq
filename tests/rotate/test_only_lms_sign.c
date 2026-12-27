#if defined(__arm__)
#error "test_only_lms_sign.c is for host tests only"
#endif
#include "test_only_lms_sign.h"

#include <string.h>

#include "sha256_sw.h"

#define CHAINS 34U
#define Q      5U

static const uint8_t I[16] = "test tree 0001";
static uint8_t y[CHAINS][32];

/* Moves chain i from one position to another; digest may be the start. */
static void walk(uint32_t i, uint32_t from, uint32_t to, uint8_t value[32])
{
    for (uint32_t j = from; j < to; j++) {
        const uint8_t prefix[7] = {0, 0, 0, Q, 0, (uint8_t)i, (uint8_t)j};
        const kdf_part_t parts[] = {{I, 16}, {prefix, 7}, {value, 32}};
        (void)sha256_sw(parts, 3, value);
    }
}

static void path_node(uint32_t level, uint8_t node[32]) { memset(node, (int)(0x30U + level), 32); }
static void secret(uint32_t i, uint8_t value[32]) { memset(value, (int)(0x60U + i), 32); }

void test_only_lms_key(uint8_t key[LMS_HSS_KEY_BYTES])
{
    static const uint8_t types[12] = {0, 0, 0, 1, 0, 0, 0, 7, 0, 0, 0, 4};
    static const uint8_t q_pblc[6] = {0, 0, 0, Q, 0x80, 0x80};
    uint32_t node = 32768U + Q;
    uint8_t leaf[6] = {0, 0, (uint8_t)(node >> 8), (uint8_t)node, 0x82, 0x82};
    uint8_t value[32];

    for (uint32_t i = 0; i < CHAINS; i++) {
        secret(i, y[i]);
        walk(i, 0, 255, y[i]);
    }
    (void)sha256_sw((const kdf_part_t[]){{I, 16}, {q_pblc, 6}, {y, sizeof y}}, 3, value);
    (void)sha256_sw((const kdf_part_t[]){{I, 16}, {leaf, 6}, {value, 32}}, 3, value);
    for (uint32_t level = 0; node > 1U; level++, node /= 2U) {
        uint8_t parent[6] = {0, 0, (uint8_t)(node / 2U >> 8), (uint8_t)(node / 2U), 0x83, 0x83};
        uint8_t other[32];
        path_node(level, other);
        const kdf_part_t left[] = {{I, 16}, {parent, 6}, {value, 32}, {other, 32}};
        const kdf_part_t right[] = {{I, 16}, {parent, 6}, {other, 32}, {value, 32}};
        (void)sha256_sw(node % 2U == 0U ? left : right, 4, value);
    }
    memcpy(key, types, 12);
    memcpy(key + 12, I, 16);
    memcpy(key + 28, value, 32);
}

void test_only_lms_sign(uint8_t signature[LMS_HSS_H15_W8_BYTES], const uint8_t *msg, size_t len)
{
    static const uint8_t q_mesg[6] = {0, 0, 0, Q, 0x81, 0x81};
    uint8_t digits[34];
    uint32_t sum = 0;

    memset(signature, 0, LMS_HSS_H15_W8_BYTES);
    signature[7] = Q;
    signature[11] = 4;
    memset(signature + 12, 0xC5, 32);
    (void)sha256_sw((const kdf_part_t[]){{I, 16}, {q_mesg, 6}, {signature + 12, 32}, {msg, len}}, 4, digits);
    for (uint32_t i = 0; i < 32U; i++) {
        sum += 255U - digits[i];
    }
    digits[32] = (uint8_t)(sum >> 8);
    digits[33] = (uint8_t)sum;
    for (uint32_t i = 0; i < CHAINS; i++) {
        secret(i, signature + 44 + 32U * i);
        walk(i, 0, digits[i], signature + 44 + 32U * i);
    }
    signature[44 + 32U * CHAINS + 3U] = 7;
    for (uint32_t level = 0; level < 15U; level++) {
        path_node(level, signature + 48 + 32U * (CHAINS + level));
    }
}
