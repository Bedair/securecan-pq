/* Crypto test program for one board: known-answer tests, then benchmarks. It stays off the bus.
 *
 * tools/crypto_test.py flashes it together with the library's 100 official ML-KEM-768 KATs and some LMS signatures of a
 * throwaway key, and judges the output. Only public test keys are used; results are compared, never sent.
 *
 * There is no test random number generator here: for the vectors, the library's own "encapsulate
 * with given randomness" function is called directly, and randombytes() is always the TRNG. */
#include <string.h>

#include "board.h"
#include "cmac_hw.h"
#include "cmac_sw.h"
#include "crypto_checks.h"
#include "kdf.h"
#include "lms.h"
#include "lms_vectors.h"
#include "metrics.h"
#include "mlkem.h"
#include "mlkem_native.h"
#include "port_crypto.h"
#include "secmem.h"
#include "sha256_sw.h"
#include "telemetry.h"
#include "trng.h"
#include "x25519.h"

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-const-variable"
#pragma GCC diagnostic ignored "-Wunused-variable"
#include "expected_test_vectors.h"
#pragma GCC diagnostic pop

/* As in a key certificate: domain, node, version and two public keys are signed. */
#define LMS_SAMPLES       3U
#define LMS_MESSAGE_BYTES 1241U

/* The 100 KATs, written to flash by tools/crypto_test.py behind the program. */
#define KAT_COUNT 100U
typedef struct {
    uint8_t seed[64]; /* Of the key pair: d, z */
    uint8_t m[32];    /* Randomness of the encapsulation */
    uint8_t ct[MLKEM_CT_BYTES];
    uint8_t ss[MLKEM_SS_BYTES];
    uint8_t dk_sha256[KDF_HASH_BYTES]; /* Of the decapsulation key, which contains the encapsulation key */
} kat_t;
typedef struct {
    char magic[8];
    uint32_t count;
    uint32_t record_bytes;
    kat_t records[KAT_COUNT];
    uint8_t lms_key[LMS_HSS_KEY_BYTES];
    uint8_t lms_signatures[LMS_SAMPLES][LMS_HSS_H15_W8_BYTES]; /* Of the first bytes of records 0, 1, 2 */
} kat_file_t;
/* Behind the program and below the log, the trust anchor and the key slots: those stay as they are. */
#define KATS ((const kat_file_t *)0x08016000U)
_Static_assert(0x16000U + sizeof(kat_file_t) <= 0x36000U, "the pages from 27 on are not ours");
#define DK_EK_OFFSET 1152U /* FIPS 203: dk = dk_PKE || ek || H(ek) || z */

#define BENCH_RUNS 100U

static bool all_passed = true;

/* Results are rare and nothing else is running: wait until the line has left. */
static void send_line(void)
{
    (void)telemetry_end();
    for (uint32_t start = board_millis(); board_millis() - start < 5U;) {
        telemetry_poll();
    }
}

static void report(const char *name, check_result_t r)
{
    telemetry_begin("test");
    telemetry_str("name", name);
    telemetry_uint("run", r.run);
    telemetry_uint("failed", r.failed);
    telemetry_uint("first", r.first_failed);
    send_line();
    all_passed = all_passed && r.run > 0U && r.failed == 0U;
}

static bool all_zero(const uint8_t *data, size_t len)
{
    uint8_t acc = 0;

    for (size_t i = 0; i < len; i++) {
        acc |= data[i];
    }
    return acc == 0U;
}

/* --- Random numbers --- */

static check_result_t check_trng(void)
{
    check_result_t r = {0};
    uint8_t a[37];
    uint8_t b[37];
    bool ok = true;

    check_add(&r, port_crypto_rng_config_ok());
    check_add(&r, randombytes(a, sizeof a) == 0 && !all_zero(a, sizeof a));
    check_add(&r, randombytes(b, sizeof b) == 0 && memcmp(a, b, sizeof a) != 0);
    for (uint32_t i = 0; i < 2000U; i++) {
        ok = ok && randombytes(a, 32U) == 0;
    }
    check_add(&r, ok && trng_faults() == 0U);

    /* Without its clock the generator must fail, leave no output, and work again afterwards. */
    memset(a, 0xA5, sizeof a);
    port_crypto_test_rng_clock(false);
    check_add(&r, randombytes(a, sizeof a) == -1 && all_zero(a, sizeof a));
    check_add(&r, trng_faults() == TRNG_ATTEMPTS);
    port_crypto_test_rng_clock(true);
    check_add(&r, randombytes(a, sizeof a) == 0 || randombytes(a, sizeof a) == 0);
    check_add(&r, port_crypto_rng_config_ok());
    return r;
}

/* --- ML-KEM --- */

static uint8_t ct[MLKEM_CT_BYTES];
static uint8_t ss[MLKEM_SS_BYTES];
static uint8_t ss2[MLKEM_SS_BYTES];
static uint8_t key[MLKEM_DK_BYTES];

static bool encaps_matches(const uint8_t *ek, const uint8_t *m, const uint8_t *expected_ct,
                           const uint8_t *expected_ss)
{
    return mlkem768_native_enc_derand(ct, ss, ek, m) == 0 &&
           memcmp(ct, expected_ct, sizeof ct) == 0 && memcmp(ss, expected_ss, sizeof ss) == 0;
}

static bool decaps_matches(const uint8_t *dk, const uint8_t *c, const uint8_t *expected_ss)
{
    return mlkem_decaps(ss, c, dk) == MLKEM_OK && memcmp(ss, expected_ss, sizeof ss) == 0;
}

/* The checks of tests/mlkem/test_mlkem.c, on the same vector. */
static check_result_t check_mlkem(void)
{
    static const size_t positions[] = {0, MLKEM_CT_BYTES / 2U, MLKEM_CT_BYTES - 1U};
    check_result_t r = {0};

    check_add(&r, encaps_matches(test_vector_pk, test_vector_m, test_vector_ct, test_vector_ss));
    check_add(&r, decaps_matches(test_vector_sk, test_vector_ct, test_vector_ss));

    /* With the hardware TRNG: round trip, and never the same result twice. */
    check_add(&r, mlkem_encaps(ct, ss, test_vector_pk) == MLKEM_OK &&
                      mlkem_decaps(ss2, ct, test_vector_sk) == MLKEM_OK &&
                      memcmp(ss, ss2, sizeof ss) == 0);
    check_add(&r, mlkem_encaps(ct, ss, test_vector_pk) == MLKEM_OK &&
                      memcmp(ss, ss2, sizeof ss) != 0);

    /* A changed ciphertext gives a different secret (implicit rejection). */
    for (size_t i = 0; i < sizeof positions / sizeof positions[0]; i++) {
        memcpy(ct, test_vector_ct, sizeof ct);
        ct[positions[i]] ^= 1U;
        check_add(&r, mlkem_decaps(ss, ct, test_vector_sk) == MLKEM_OK &&
                          memcmp(ss, test_vector_ss, sizeof ss) != 0 && !all_zero(ss, sizeof ss));
    }

    /* Invalid keys are refused and leave no output. */
    memcpy(key, test_vector_pk, MLKEM_EK_BYTES);
    key[0] = 0xFFU;
    key[1] |= 0x0FU;
    check_add(&r, mlkem_encaps(ct, ss, key) == MLKEM_ERR_KEY && all_zero(ct, sizeof ct) &&
                      all_zero(ss, sizeof ss));
    memcpy(key, test_vector_sk, sizeof key);
    key[DK_EK_OFFSET] ^= 1U;
    check_add(&r, mlkem_decaps(ss, test_vector_ct, key) == MLKEM_ERR_KEY &&
                      all_zero(ss, sizeof ss));

    /* No random numbers, no encapsulation. */
    port_crypto_test_rng_clock(false);
    check_add(&r, mlkem_encaps(ct, ss, test_vector_pk) == MLKEM_ERR_RNG &&
                      all_zero(ct, sizeof ct) && all_zero(ss, sizeof ss));
    port_crypto_test_rng_clock(true);
    check_add(&r, mlkem_encaps(ct, ss, test_vector_pk) == MLKEM_OK);
    return r;
}

static bool kats_present(void)
{
    return memcmp(KATS->magic, "MLKEMKAT", 8U) == 0 && KATS->count == KAT_COUNT &&
           KATS->record_bytes == sizeof(kat_t);
}

static uint8_t new_ek[MLKEM_EK_BYTES];

/* The key pair of KAT i in new_ek and key. */
static bool make_kat_key(uint32_t i)
{
    const kdf_part_t dk = {key, sizeof key};
    uint8_t digest[KDF_HASH_BYTES];

    return mlkem768_native_keypair_derand(new_ek, key, KATS->records[i].seed) == 0 && kdf_sha256(&dk, 1U, digest) &&
           memcmp(digest, KATS->records[i].dk_sha256, sizeof digest) == 0 &&
           memcmp(new_ek, key + DK_EK_OFFSET, sizeof new_ek) == 0;
}

/* Three checks per KAT: key generation, encapsulation and decapsulation. */
static check_result_t check_mlkem_kats(void)
{
    check_result_t r = {0};

    for (uint32_t i = 0; kats_present() && i < KAT_COUNT; i++) {
        const kat_t *k = &KATS->records[i];

        check_add(&r, make_kat_key(i));
        check_add(&r, encaps_matches(new_ek, k->m, k->ct, k->ss));
        check_add(&r, decaps_matches(key, k->ct, k->ss));
    }
    return r;
}

/* A new key pair works, and the next one is another. */
static check_result_t check_mlkem_keypair(void)
{
    static uint8_t ek[MLKEM_EK_BYTES];
    static uint8_t dk[MLKEM_DK_BYTES];
    uint8_t before[32];
    check_result_t r = {0};

    for (uint32_t i = 0; i < 20U; i++) {
        memcpy(before, ek, sizeof before);
        check_add(&r, mlkem_keypair(ek, dk) == MLKEM_OK && memcmp(before, ek, sizeof before) != 0 &&
                          memcmp(ek, dk + DK_EK_OFFSET, sizeof ek) == 0 &&
                          mlkem_encaps(ct, ss, ek) == MLKEM_OK && mlkem_decaps(ss2, ct, dk) == MLKEM_OK &&
                          memcmp(ss, ss2, sizeof ss) == 0);
    }
    port_crypto_test_rng_clock(false);
    check_add(&r, mlkem_keypair(ek, dk) == MLKEM_ERR_RNG && all_zero(ek, sizeof ek) && all_zero(dk, sizeof dk));
    port_crypto_test_rng_clock(true);
    check_add(&r, mlkem_keypair(ek, dk) == MLKEM_OK);
    secmem_zero(dk, sizeof dk);
    return r;
}

/* --- SHA-256 straight on the registers, and LMS --- */

/* Three ways to the same hash, one after the other, for every length and several splits. The first one is
 * tested against official vectors above; it must also survive the others using the block in between. */
static check_result_t check_sha256_public(void)
{
    const uint8_t *data = (const uint8_t *)KATS; /* Any bytes */
    check_result_t r = {0};
    uint8_t digest[3][KDF_HASH_BYTES];

    for (uint32_t len = 0; len < 1500U; len += len < 300U ? 1U : 37U) {
        for (uint32_t split = 0; split < 5U; split++) {
            uint32_t first = len * split / 5U;
            uint32_t second = (len - first) / 2U;
            /* At odd addresses too */
            const kdf_part_t parts[] = {{data + split, first},
                                        {data + 777U, second},
                                        {data + 1001U + len % 4U, len - first - second}};
            bool ok = kdf_sha256(parts, 3U, digest[0]) && port_crypto_sha256_public(parts, 3U, digest[1]) &&
                      sha256_sw(parts, 3U, digest[2]);

            check_add(&r, ok && memcmp(digest[0], digest[1], sizeof digest[0]) == 0 &&
                              memcmp(digest[0], digest[2], sizeof digest[0]) == 0);
        }
    }
    return r;
}

static uint8_t signature[2048];

static lms_result_t run_lms(lms_hash_t hash, const uint8_t *lms_key, const uint8_t *msg, size_t msg_len,
                            const uint8_t *sig, size_t sig_len, uint32_t changed)
{
    lms_verify_t v;
    lms_result_t result;

    if (sig_len > sizeof signature) {
        return LMS_FAILED;
    }
    memcpy(signature, sig, sig_len);
    if (changed < sig_len) {
        signature[changed] ^= 1U;
    }
    lms_begin(&v, hash, lms_key, &(kdf_part_t){msg, msg_len}, 1U, signature, sig_len);
    do {
        result = lms_step(&v, 256U);
    } while (result == LMS_BUSY);
    return result;
}

/* An RFC 8554 test case: the signed second key, the message, and the upper signature changed. */
static void check_rfc(check_result_t *r, const uint8_t *rfc_key, const uint8_t *msg, size_t msg_len,
                      const uint8_t *sig, size_t sig_len, size_t upper_len)
{
    const uint8_t *second = sig + 4 + upper_len;
    size_t lower_len = sig_len - 4U - upper_len - LMS_KEY_BYTES;

    /* Case 2's upper signature is 2508 bytes, longer than any the nodes accept */
    check_add(r, run_lms(port_crypto_sha256_public, second, msg, msg_len, second + LMS_KEY_BYTES, lower_len,
                         UINT32_MAX) == LMS_GOOD);
    if (upper_len <= sizeof signature) {
        check_add(r, run_lms(port_crypto_sha256_public, rfc_key + 4, second, LMS_KEY_BYTES, sig + 4, upper_len,
                             UINT32_MAX) == LMS_GOOD);
    }
    for (uint32_t i = 0; i < lower_len; i += 29U) {
        check_add(r, run_lms(port_crypto_sha256_public, second, msg, msg_len, second + LMS_KEY_BYTES,
                             lower_len, i) == LMS_BAD);
    }
}

static check_result_t check_lms(void)
{
    static const lms_hash_t hashes[] = {port_crypto_sha256_public, kdf_sha256, sha256_sw};
    check_result_t r = {0};

    check_rfc(&r, lms_case1_key, lms_case1_message, sizeof lms_case1_message, lms_case1_signature,
              sizeof lms_case1_signature, LMS_SIGNATURE_BYTES(34U, 5U));
    check_rfc(&r, lms_case2_key, lms_case2_message, sizeof lms_case2_message, lms_case2_signature,
              sizeof lms_case2_signature, LMS_SIGNATURE_BYTES(67U, 10U));
    for (uint32_t i = 0; i < 3U * LMS_SAMPLES; i++) {
        const uint8_t *sig = KATS->lms_signatures[i % LMS_SAMPLES] + 4;
        const uint8_t *msg = (const uint8_t *)&KATS->records[i % LMS_SAMPLES];

        check_add(&r, run_lms(hashes[i / 3U], KATS->lms_key + 4, msg, LMS_MESSAGE_BYTES, sig,
                              LMS_HSS_H15_W8_BYTES - 4U, UINT32_MAX) == LMS_GOOD);
        check_add(&r, run_lms(hashes[i / 3U], KATS->lms_key + 4, msg, LMS_MESSAGE_BYTES, sig,
                              LMS_HSS_H15_W8_BYTES - 4U, 100U * i) == LMS_BAD);
    }
    return r;
}

/* --- Benchmarks: each function does one operation on inputs that differ per run --- */

static cmac_hw_t hw;
static cmac_sw_t sw;
static uint8_t mac_input[BENCH_RUNS][14]; /* CAN ID 4 | Data ID 2 | payload 4 | freshness 4 */
static uint8_t tags[BENCH_RUNS][8];
static uint8_t secret_in[2U * (MLKEM_SS_BYTES + X25519_BYTES)];
static uint8_t transcript_hash[KDF_HASH_BYTES];

static bool bench_nothing(uint32_t i)
{
    (void)i;
    return true;
}

static bool bench_encaps(uint32_t i)
{
    (void)i;
    return mlkem_encaps(ct, ss, new_ek) == MLKEM_OK;
}

static bool bench_decaps(uint32_t i)
{
    return decaps_matches(key, KATS->records[i].ct, KATS->records[i].ss);
}

/* The size of the handshake's transcript: HELLO, CT_A and CT_B. */
static bool bench_transcript(uint32_t i)
{
    const kat_t *k = &KATS->records[i];
    const uint8_t *data = (const uint8_t *)k; /* Any bytes */
    const kdf_part_t parts[] = {{data, 49U}, {k->ct, MLKEM_CT_BYTES}, {data, 65U}, {data + 65U, 1089U}};

    return kdf_sha256(parts, 4U, transcript_hash);
}

/* The session key derivation of docs/spec.md. */
static bool bench_hkdf(uint32_t i)
{
    static const char label[] = "SecureCAN-PQ v2";
    const kdf_part_t ikm[] = {{secret_in, 32U}, {secret_in + 32, 32U},
                              {secret_in + 64, 32U}, {secret_in + 96, 32U}};
    const kdf_part_t info[] = {{label, sizeof label - 1U}, {transcript_hash, KDF_HASH_BYTES}};

    secret_in[0] = (uint8_t)i;
    return kdf_hkdf(KATS->records[i].seed, 48U, ikm, 4U, info, 2U, ss, sizeof ss);
}

static bool bench_keypair(uint32_t i)
{
    (void)i;
    return mlkem_keypair(new_ek, key) == MLKEM_OK;
}

static bool bench_lms(lms_hash_t hash, uint32_t i)
{
    uint32_t n = i % LMS_SAMPLES;

    return run_lms(hash, KATS->lms_key + 4, (const uint8_t *)&KATS->records[n], LMS_MESSAGE_BYTES, KATS->lms_signatures[n] + 4,
                   LMS_HSS_H15_W8_BYTES - 4U, UINT32_MAX) == LMS_GOOD;
}
static bool bench_lms_registers(uint32_t i) { return bench_lms(port_crypto_sha256_public, i); }
static bool bench_lms_hal(uint32_t i) { return bench_lms(kdf_sha256, i); }
static bool bench_lms_sw(uint32_t i) { return bench_lms(sha256_sw, i); }

static uint8_t x_secret[X25519_BYTES];
static uint8_t x_public[X25519_BYTES];
static uint8_t x_peer[X25519_BYTES];

static bool bench_x25519_keypair(uint32_t i)
{
    (void)i;
    return x25519_keypair(x_secret, x_public);
}

/* Another private and public key in every run: the previous result becomes the peer's key. */
static bool bench_x25519_shared(uint32_t i)
{
    bool ok = x25519_shared(x_peer, x_secret, x_public);

    x_secret[i % X25519_BYTES] ^= x_peer[0] | 1U;
    memcpy(x_public, x_peer, sizeof x_public);
    return ok;
}

static bool bench_hw_sign(uint32_t i)
{
    return cmac_hw_sign(&hw, mac_input[i], sizeof mac_input[i], tags[i], 8U);
}

static bool bench_hw_verify(uint32_t i)
{
    return cmac_hw_verify(&hw, mac_input[i], sizeof mac_input[i], tags[i], 8U);
}

static bool bench_sw_sign(uint32_t i)
{
    return cmac_sw_sign(&sw, mac_input[i], sizeof mac_input[i], tags[i], 8U);
}

static bool bench_sw_verify(uint32_t i)
{
    return cmac_sw_verify(&sw, mac_input[i], sizeof mac_input[i], tags[i], 8U);
}

/* prepare, if there is one, is not measured. */
static void bench_n(const char *name, bool (*prepare)(uint32_t), bool (*fn)(uint32_t), uint32_t runs)
{
    static uint32_t samples[BENCH_RUNS];
    bool ok = true;

    for (uint32_t i = 0; i < runs; i++) {
        ok = (prepare == NULL || prepare(i)) && ok;
        uint32_t start = board_cycles();
        bool good = fn(i);
        samples[i] = board_cycles() - start;
        ok = ok && good;
    }
    metrics_summary_t s = metrics_summarise(samples, runs);

    telemetry_begin("bench");
    telemetry_str("name", name);
    telemetry_uint("runs", runs);
    telemetry_uint("median", s.median);
    telemetry_uint("min", s.min);
    telemetry_uint("max", s.max);
    telemetry_uint("ok", ok ? 1U : 0U);
    send_line();
    all_passed = all_passed && ok;
}

static void bench(const char *name, bool (*fn)(uint32_t))
{
    bench_n(name, NULL, fn, BENCH_RUNS);
}

/* Does the time of X25519 depend on the keys? Measured without interrupts, so that nothing else can
 * change it. First the private keys differ: 98 random ones and the two extreme ones. Then the peer's
 * keys do. All keys are made beforehand: the code between two measurements is always the same. */
static void x25519_timing(void)
{
    static const char *const NAMES[] = {"private keys", "public keys"};
    static uint8_t keys[BENCH_RUNS][X25519_BYTES];
    static const uint8_t base[X25519_BYTES] = {9};

    for (uint32_t varied = 0; varied < 2U; varied++) {
        uint32_t least = UINT32_MAX;
        uint32_t most = 0;
        bool ok = randombytes(&keys[0][0], sizeof keys) == 0;

        if (varied == 0U) {
            memset(keys[40], 0x00, X25519_BYTES);
            memset(keys[70], 0xFF, X25519_BYTES);
        }
        for (uint32_t i = 0; i < BENCH_RUNS + 2U; i++) {
            const uint8_t *key_now = keys[i % BENCH_RUNS];
            const uint8_t *secret = varied == 0U ? key_now : keys[0];
            const uint8_t *peer = varied == 0U ? base : key_now;
            uint32_t start;
            uint32_t cycles;

            __asm__ volatile("cpsid i" : : : "memory");
            start = board_cycles();
            ok = x25519_shared(x_peer, secret, peer) && ok;
            cycles = board_cycles() - start;
            __asm__ volatile("cpsie i" : : : "memory");
            if (i >= 2U) { /* The first runs fill the instruction cache */
                least = cycles < least ? cycles : least;
                most = cycles > most ? cycles : most;
            }
        }
        telemetry_begin("timing");
        telemetry_str("varied", NAMES[varied]);
        telemetry_uint("runs", BENCH_RUNS);
        telemetry_uint("min", least);
        telemetry_uint("max", most);
        telemetry_uint("ok", ok ? 1U : 0U);
        send_line();
        all_passed = all_passed && ok;
    }
    secmem_zero(keys, sizeof keys);
}

static void stack_x25519(void)
{
    for (uint32_t i = 0; i < 20U; i++) {
        all_passed = bench_x25519_keypair(i) && bench_x25519_shared(i) && all_passed;
    }
}

static void stack_keypair(void)
{
    for (uint32_t i = 0; i < 20U; i++) {
        all_passed = bench_keypair(i) && all_passed;
    }
}

static void stack_lms(void)
{
    all_passed = bench_lms_registers(0) && all_passed;
}

static void stack_encaps(void)
{
    for (uint32_t i = 0; i < 20U; i++) {
        all_passed = bench_encaps(i) && all_passed;
    }
}

static void stack_decaps(void)
{
    for (uint32_t i = 0; i < 20U; i++) {
        all_passed = bench_decaps(0) && all_passed;
    }
}

static void stack(const char *name, void (*fn)(void))
{
    telemetry_begin("stack");
    telemetry_str("name", name);
    telemetry_uint("bytes", board_stack_peak(fn));
    send_line();
}

static void run_benchmarks(void)
{
    bool ready = randombytes(&mac_input[0][0], sizeof mac_input) == 0 &&
                 cmac_hw_init(&hw, test_vector_ss) && cmac_sw_init(&sw, test_vector_ss);

    all_passed = all_passed && ready;
    bench("nothing", bench_nothing);
    bench("mlkem_keypair", bench_keypair);
    bench_n("mlkem_encaps", make_kat_key, bench_encaps, BENCH_RUNS);
    bench_n("mlkem_decaps", make_kat_key, bench_decaps, BENCH_RUNS);
    bench("x25519_keypair", bench_x25519_keypair);
    bench("x25519_shared", bench_x25519_shared);
    x25519_timing();
    bench("transcript_hash", bench_transcript);
    bench("hkdf", bench_hkdf);
    bench("cmac_hw_sign", bench_hw_sign);
    bench("cmac_hw_verify", bench_hw_verify);
    bench("cmac_sw_sign", bench_sw_sign);
    bench("cmac_sw_verify", bench_sw_verify);
    bench_n("lms_registers", NULL, bench_lms_registers, 30U);
    bench_n("lms_hal", NULL, bench_lms_hal, 30U);
    bench_n("lms_software", NULL, bench_lms_sw, 30U);
    stack("mlkem_keypair", stack_keypair);
    stack("lms", stack_lms);
    all_passed = make_kat_key(0) && all_passed;
    stack("mlkem_encaps", stack_encaps);
    stack("mlkem_decaps", stack_decaps);
    stack("x25519", stack_x25519);
    secmem_zero(key, sizeof key);
}

int main(void)
{
    board_init();
    telemetry_init("T");

    telemetry_begin("start");
    telemetry_uint("init", port_crypto_init() ? 1U : 0U);
    telemetry_uint("kats", kats_present() ? 1U : 0U);
    telemetry_uint("hz", board_core_hz());
    send_line();

    report("trng", check_trng());
    report("sha256", check_sha256());
    report("hkdf", check_hkdf());
    report("x25519", check_x25519());
    report("cmac_sw", check_cmac_sw());
    report("cmac_hw", check_cmac_hw());
    report("cmac_match", check_cmac_match());
    report("mlkem", check_mlkem());
    report("mlkem_keypair", check_mlkem_keypair());
    report("mlkem_kat", check_mlkem_kats());
    if (kats_present()) {
        report("sha256_public", check_sha256_public());
        report("lms", check_lms());
        run_benchmarks();
    }

    telemetry_begin("end");
    telemetry_uint("pass", all_passed ? 1U : 0U);
    telemetry_uint("drop", telemetry_dropped());
    send_line();
    for (;;) {
        board_blink(all_passed ? 500U : 100U);
    }
}
