#include "lms.h"

#include <string.h>

/* RFC 8554, section 7.1: what a hash is for. Chain hashes have the chain number in this place, which is
 * never that large. */
static const uint8_t D_PBLC[2] = {0x80, 0x80};
static const uint8_t D_MESG[2] = {0x81, 0x81};
static const uint8_t D_LEAF[2] = {0x82, 0x82};
static const uint8_t D_INTR[2] = {0x83, 0x83};

#define I_AT  8U  /* In the key */
#define T1_AT 24U
#define C_AT  8U  /* In the signature */
#define Y_AT  40U
#define CHAIN_AT    20U /* In the prefix */
#define POSITION_AT 22U

static uint32_t get_u32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

static void put_u32(uint8_t *p, uint32_t value)
{
    p[0] = (uint8_t)(value >> 24);
    p[1] = (uint8_t)(value >> 16);
    p[2] = (uint8_t)(value >> 8);
    p[3] = (uint8_t)value;
}

/* Digit i of the message hash with its checksum. */
static uint32_t digit(const lms_verify_t *v, uint32_t i)
{
    if (v->w == 8U) {
        return v->digits[i];
    }
    return (v->digits[i / 2U] >> (i % 2U == 0U ? 4U : 0U)) & 0x0FU;
}

static bool set_parameters(lms_verify_t *v)
{
    uint32_t lms_type = get_u32(v->key);
    uint32_t ots_type = get_u32(v->key + 4);

    v->height = lms_type == LMS_SHA256_M32_H5    ? 5U
                : lms_type == LMS_SHA256_M32_H10 ? 10U
                : lms_type == LMS_SHA256_M32_H15 ? 15U
                                                 : 0U;
    v->w = ots_type == LMOTS_SHA256_N32_W4 ? 4U : ots_type == LMOTS_SHA256_N32_W8 ? 8U : 0U;
    v->chains = v->w == 4U ? 67U : 34U;
    return v->height != 0U && v->w != 0U;
}

/* The digits of the message hash and, against changing them upwards, their checksum. */
static bool hash_message(lms_verify_t *v, const uint8_t *c, const kdf_part_t *message, size_t parts)
{
    kdf_part_t all[3U + LMS_MAX_MESSAGE_PARTS] = {
        {v->prefix, CHAIN_AT}, {D_MESG, sizeof D_MESG}, {c, KDF_HASH_BYTES}};
    uint32_t largest = (1U << v->w) - 1U;
    uint32_t sum = 0;

    for (size_t i = 0; i < parts; i++) {
        all[3U + i] = message[i];
    }
    if (!v->hash(all, 3U + parts, v->digits)) {
        return false;
    }
    for (uint32_t i = 0; i < KDF_HASH_BYTES * 8U / v->w; i++) {
        sum += largest - digit(v, i);
    }
    sum <<= v->w == 4U ? 4U : 0U; /* RFC 8554, table 1: ls */
    v->digits[KDF_HASH_BYTES] = (uint8_t)(sum >> 8);
    v->digits[KDF_HASH_BYTES + 1U] = (uint8_t)sum;
    return true;
}

static void start_chain(lms_verify_t *v, uint32_t chain)
{
    v->chain = chain;
    if (chain < v->chains) {
        v->prefix[CHAIN_AT] = (uint8_t)(chain >> 8);
        v->prefix[CHAIN_AT + 1U] = (uint8_t)chain;
        v->prefix[POSITION_AT] = (uint8_t)digit(v, chain);
    }
}

void lms_begin(lms_verify_t *v, lms_hash_t hash, const uint8_t *key, const kdf_part_t *message,
               size_t message_parts, uint8_t *signature, size_t signature_len)
{
    uint32_t q;
    uint32_t type_at;

    memset(v, 0, sizeof *v);
    v->hash = hash;
    v->key = key;
    v->result = LMS_BAD;
    if (!set_parameters(v) || message_parts > LMS_MAX_MESSAGE_PARTS ||
        signature_len != LMS_SIGNATURE_BYTES(v->chains, v->height)) {
        return;
    }
    q = get_u32(signature);
    type_at = Y_AT + v->chains * KDF_HASH_BYTES;
    if (q >> v->height != 0U || get_u32(signature + 4) != get_u32(key + 4) ||
        get_u32(signature + type_at) != get_u32(key)) {
        return;
    }
    memcpy(v->prefix, key + I_AT, LMS_I_BYTES);
    put_u32(v->prefix + LMS_I_BYTES, q);
    v->y = signature + Y_AT;
    v->path = signature + type_at + 4U;
    if (!hash_message(v, signature + C_AT, message, message_parts)) {
        v->result = LMS_FAILED;
        return;
    }
    start_chain(v, 0U);
    v->result = LMS_BUSY;
}

void lms_hss_begin(lms_verify_t *v, lms_hash_t hash, const uint8_t *key, const kdf_part_t *message,
                   size_t message_parts, uint8_t *signature, size_t signature_len)
{
    /* The key counts levels, the signature the signed public keys between them: 1 and 0. */
    if (signature_len < 4U || get_u32(key) != 1U || get_u32(signature) != 0U) {
        memset(v, 0, sizeof *v);
        v->result = LMS_BAD;
        return;
    }
    lms_begin(v, hash, key + 4, message, message_parts, signature + 4, signature_len - 4U);
}

/* All chains are done: hash their ends to the one-time public key, and that to the leaf. */
static bool compute_leaf(lms_verify_t *v)
{
    uint8_t node[4];
    const kdf_part_t ends[] = {
        {v->prefix, CHAIN_AT}, {D_PBLC, sizeof D_PBLC}, {v->y, v->chains * KDF_HASH_BYTES}};
    const kdf_part_t leaf[] = {{v->prefix, LMS_I_BYTES}, {node, sizeof node}, {D_LEAF, sizeof D_LEAF},
                               {v->value, KDF_HASH_BYTES}};

    v->node = (1U << v->height) + get_u32(v->prefix + LMS_I_BYTES);
    put_u32(node, v->node);
    return v->hash(ends, 3U, v->value) && v->hash(leaf, 4U, v->value);
}

/* One step up the tree, with the neighbour from the signature. */
static bool climb(lms_verify_t *v)
{
    uint8_t parent[4];
    const uint8_t *other = v->path + v->level * KDF_HASH_BYTES;
    bool right = (v->node & 1U) != 0U;
    const kdf_part_t parts[] = {{v->prefix, LMS_I_BYTES}, {parent, sizeof parent}, {D_INTR, sizeof D_INTR},
                                {right ? other : v->value, KDF_HASH_BYTES},
                                {right ? v->value : other, KDF_HASH_BYTES}};

    v->node /= 2U;
    v->level++;
    put_u32(parent, v->node);
    return v->hash(parts, 5U, v->value);
}

lms_result_t lms_step(lms_verify_t *v, uint32_t max_hashes)
{
    uint32_t last = (1U << v->w) - 1U;

    while (v->result == LMS_BUSY && max_hashes > 0U) {
        bool ok = true;

        if (v->chain < v->chains) {
            uint8_t *value = v->y + v->chain * KDF_HASH_BYTES;
            const kdf_part_t parts[] = {{v->prefix, sizeof v->prefix}, {value, KDF_HASH_BYTES}};

            if (v->prefix[POSITION_AT] == last) {
                start_chain(v, v->chain + 1U);
                continue;
            }
            ok = v->hash(parts, 2U, value);
            v->prefix[POSITION_AT]++;
        } else if (v->node == 0U) {
            ok = compute_leaf(v);
        } else if (v->node > 1U) {
            ok = climb(v);
        } else {
            v->result = memcmp(v->value, v->key + T1_AT, KDF_HASH_BYTES) == 0 ? LMS_GOOD : LMS_BAD;
            break;
        }
        if (!ok) {
            v->result = LMS_FAILED;
        }
        max_hashes--;
    }
    return v->result;
}
