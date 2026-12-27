/* The LMS check against RFC 8554, Appendix F, and against the PC signer (tools/lms_signer.py).
 *
 *   test_lms <file written by test_signer.py> */
#include <string.h>

#include "check.h"
#include "lms.h"
#include "lms_vectors.h"
#include "rotate.h"
#include "sha256_sw.h"

static uint32_t hashes;
static bool hash_fails;

static bool counted_hash(const kdf_part_t *parts, size_t count, uint8_t digest[KDF_HASH_BYTES])
{
    hashes++;
    return sha256_sw(parts, count, digest) && !hash_fails;
}

static lms_result_t finish(lms_verify_t *v, uint32_t step)
{
    lms_result_t result;

    do {
        uint32_t before = hashes;
        result = lms_step(v, step);
        CHECK(hashes - before <= step + 1U); /* The leaf takes two */
    } while (result == LMS_BUSY);
    CHECK(lms_step(v, step) == result);
    return result;
}

static uint8_t copy[4096]; /* The check overwrites the signature */

static lms_result_t check_lms(const uint8_t *key, const uint8_t *msg, size_t msg_len, const uint8_t *sig,
                              size_t sig_len, uint32_t step)
{
    lms_verify_t v;
    /* In two parts, to test the joining as well */
    const kdf_part_t parts[] = {{msg, msg_len / 3U}, {msg + msg_len / 3U, msg_len - msg_len / 3U}};

    /* At the end of the array: the sanitizer notices any access behind the signature */
    memcpy(copy + sizeof copy - sig_len, sig, sig_len);
    lms_begin(&v, counted_hash, key, parts, 2, copy + sizeof copy - sig_len, sig_len);
    return finish(&v, step);
}

/* One signature: right, and with every byte of it, of the key and of the message changed. */
static void check_every_byte(const uint8_t *key, const uint8_t *msg, size_t msg_len, const uint8_t *sig,
                             size_t sig_len)
{
    static uint8_t k[LMS_KEY_BYTES];
    static uint8_t m[4096];
    static uint8_t s[4096];

    memcpy(k, key, sizeof k);
    memcpy(m, msg, msg_len);
    memcpy(s, sig, sig_len);
    CHECK(check_lms(k, m, msg_len, s, sig_len, 1U) == LMS_GOOD);
    CHECK(check_lms(k, m, msg_len, s, sig_len, 100000U) == LMS_GOOD);
    for (size_t i = 0; i < sig_len; i++) {
        s[i] ^= (uint8_t)(1U << (i % 8U));
        CHECK(check_lms(k, m, msg_len, s, sig_len, 1000U) == LMS_BAD);
        s[i] = sig[i];
    }
    for (uint32_t q = 1024; q != 0U; q *= 2U) { /* Leaves that do not exist */
        for (uint32_t i = 0; i < 4U; i++) {
            s[i] = (uint8_t)(q >> (24U - 8U * i));
        }
        CHECK(check_lms(k, m, msg_len, s, sig_len, 1000U) == LMS_BAD);
    }
    memcpy(s, sig, 4);
    for (size_t i = 0; i < sizeof k; i++) {
        k[i] ^= (uint8_t)(1U << (i % 8U));
        CHECK(check_lms(k, m, msg_len, s, sig_len, 1000U) == LMS_BAD);
        k[i] = key[i];
    }
    for (size_t i = 0; i < msg_len; i += 1U + msg_len / 100U) {
        m[i] ^= 0x80U;
        CHECK(check_lms(k, m, msg_len, s, sig_len, 1000U) == LMS_BAD);
        m[i] = msg[i];
    }
    CHECK(check_lms(k, m, msg_len - 1U, s, sig_len, 1000U) == LMS_BAD);
    for (size_t len = 0; len < sig_len; len += len < 100U ? 1U : 32U) {
        CHECK(check_lms(k, m, msg_len, s, len, 1000U) == LMS_BAD);
    }
    CHECK(check_lms(k, m, msg_len, s, sig_len + 1U, 1000U) == LMS_BAD);
    CHECK(check_lms(k, m, msg_len, s, sig_len, 1000U) == LMS_GOOD);
}

/* The two levels one after the other. */
static void test_rfc(const uint8_t *key, size_t key_len, const uint8_t *msg, size_t msg_len, const uint8_t *sig,
                     size_t sig_len, uint32_t p, uint32_t h, uint32_t leaf_top, uint32_t leaf_low)
{
    size_t top_len = LMS_SIGNATURE_BYTES(p, h);
    size_t low_len = LMS_SIGNATURE_BYTES(34U, 5U);
    const uint8_t *second = sig + 4 + top_len;

    CHECK(key_len == LMS_HSS_KEY_BYTES && key[3] == 2U && sig[3] == 1U);
    CHECK(sig_len == 4U + top_len + LMS_KEY_BYTES + low_len);
    CHECK(sig[7] == leaf_top && second[LMS_KEY_BYTES + 3U] == leaf_low);
    check_every_byte(key + 4, second, LMS_KEY_BYTES, sig + 4, top_len);
    check_every_byte(second, msg, msg_len, second + LMS_KEY_BYTES, low_len);

    /* The nodes accept one level only. */
    lms_verify_t v;
    memcpy(copy, sig, sig_len);
    lms_hss_begin(&v, counted_hash, key, &(kdf_part_t){msg, msg_len}, 1, copy, sig_len);
    CHECK(finish(&v, 1000U) == LMS_BAD);

    hash_fails = true;
    CHECK(check_lms(key + 4, second, LMS_KEY_BYTES, sig + 4, top_len, 10U) == LMS_FAILED);
    hash_fails = false;
}

/* File: HSS key, then certificates (docs/spec.md): node, version, ek, S, signature. */
static void test_signer(const char *path)
{
    static const char domain[] = "SecureCAN-PQ cert v1";
    static uint8_t key[LMS_HSS_KEY_BYTES];
    static uint8_t cert[ROT_CERT_BYTES];
    static uint8_t signed_part[20 + ROT_CERT_BYTES];
    const size_t body = ROT_CERT_BYTES - LMS_HSS_H15_W8_BYTES;
    uint32_t count = 0;
    FILE *f = fopen(path, "rb");

    CHECK(ROT_CERT_BYTES == 2837U && LMS_HSS_H15_W8_BYTES == 1616U);
    CHECK(f != NULL && fread(key, 1, sizeof key, f) == sizeof key);
    while (fread(cert, 1, sizeof cert, f) == sizeof cert) {
        const uint8_t *sig = cert + body;
        lms_verify_t v;

        memcpy(signed_part, domain, 20);
        memcpy(signed_part + 20, cert, body);
        memcpy(copy, sig, LMS_HSS_H15_W8_BYTES);
        hashes = 0;
        lms_hss_begin(&v, counted_hash, key, &(kdf_part_t){signed_part, 20 + body}, 1, copy, LMS_HSS_H15_W8_BYTES);
        CHECK(finish(&v, 256U) == LMS_GOOD);
        CHECK(hashes > 3000U && hashes < 6000U);
        if (count == 0U) {
            check_every_byte(key + 4, signed_part, 20 + body, sig + 4, LMS_HSS_H15_W8_BYTES - 4U);
            for (size_t i = 0; i < 8U; i++) { /* Level counts of key and signature */
                uint8_t *changed = i < 4U ? &key[i] : &copy[i - 4U];

                memcpy(copy, sig, LMS_HSS_H15_W8_BYTES);
                *changed ^= 1U;
                lms_hss_begin(&v, counted_hash, key, &(kdf_part_t){signed_part, 20 + body}, 1, copy,
                              LMS_HSS_H15_W8_BYTES);
                CHECK(finish(&v, 1000U) == LMS_BAD);
                *changed ^= 1U;
            }
        }
        count++;
    }
    fclose(f);
    CHECK(count == 8U);
}

int main(int argc, char **argv)
{
    test_rfc(lms_case1_key, sizeof lms_case1_key, lms_case1_message, sizeof lms_case1_message,
             lms_case1_signature, sizeof lms_case1_signature, 34U, 5U, 5U, 10U);
    test_rfc(lms_case2_key, sizeof lms_case2_key, lms_case2_message, sizeof lms_case2_message,
             lms_case2_signature, sizeof lms_case2_signature, 67U, 10U, 3U, 4U);
    CHECK(argc == 2);
    test_signer(argv[1]);
    return 0;
}
