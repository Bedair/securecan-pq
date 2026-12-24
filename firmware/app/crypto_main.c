/* Crypto test program for one board: known-answer tests, then benchmarks. It stays off the bus.
 *
 * tools/crypto_test.py flashes it together with the library's 100 official ML-KEM-768 KATs and
 * judges the output. Only public test keys are used; results are compared, never sent.
 *
 * There is no test random number generator here: for the vectors, the library's own "encapsulate
 * with given randomness" function is called directly, and randombytes() is always the TRNG. */
#include <string.h>

#include "board.h"
#include "cmac_hw.h"
#include "cmac_sw.h"
#include "crypto_checks.h"
#include "kdf.h"
#include "metrics.h"
#include "mlkem.h"
#include "mlkem_native.h"
#include "port_crypto.h"
#include "telemetry.h"
#include "trng.h"

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-const-variable"
#pragma GCC diagnostic ignored "-Wunused-variable"
#include "expected_test_vectors.h"
#pragma GCC diagnostic pop

/* The 100 KATs, written to flash by tools/crypto_test.py behind the program. */
#define KAT_COUNT 100U
typedef struct {
    uint8_t dk[MLKEM_DK_BYTES]; /* Contains the encapsulation key */
    uint8_t m[32];              /* Randomness of the encapsulation */
    uint8_t ct[MLKEM_CT_BYTES];
    uint8_t ss[MLKEM_SS_BYTES];
} kat_t;
typedef struct {
    char magic[8];
    uint32_t count;
    uint32_t record_bytes;
    kat_t records[KAT_COUNT];
} kat_file_t;
#define KATS ((const kat_file_t *)0x08020000U)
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

/* Two checks per KAT: encapsulation and decapsulation. */
static check_result_t check_mlkem_kats(void)
{
    check_result_t r = {0};

    for (uint32_t i = 0; kats_present() && i < KAT_COUNT; i++) {
        const kat_t *k = &KATS->records[i];

        check_add(&r, encaps_matches(k->dk + DK_EK_OFFSET, k->m, k->ct, k->ss));
        check_add(&r, decaps_matches(k->dk, k->ct, k->ss));
    }
    return r;
}

/* --- Benchmarks: each function does one operation on inputs that differ per run --- */

static cmac_hw_t hw;
static cmac_sw_t sw;
static uint8_t mac_input[BENCH_RUNS][14]; /* CAN ID 4 | Data ID 2 | payload 4 | freshness 4 */
static uint8_t tags[BENCH_RUNS][8];
static uint8_t secret_in[2U * MLKEM_SS_BYTES];
static uint8_t transcript_hash[KDF_HASH_BYTES];

static bool bench_nothing(uint32_t i)
{
    (void)i;
    return true;
}

static bool bench_encaps(uint32_t i)
{
    return mlkem_encaps(ct, ss, KATS->records[i].dk + DK_EK_OFFSET) == MLKEM_OK;
}

static bool bench_decaps(uint32_t i)
{
    return decaps_matches(KATS->records[i].dk, KATS->records[i].ct, KATS->records[i].ss);
}

/* The size of the handshake's transcript: two nonces and two ciphertexts. */
static bool bench_transcript(uint32_t i)
{
    const kat_t *k = &KATS->records[i];
    const kdf_part_t parts[] = {
        {k->m, 32U}, {k->ct, MLKEM_CT_BYTES}, {k->ss, 32U}, {k->ct, MLKEM_CT_BYTES}};

    return kdf_sha256(parts, 4U, transcript_hash);
}

/* The session key derivation of docs/spec.md. */
static bool bench_hkdf(uint32_t i)
{
    static const char label[] = "SecureCAN-PQ v1";
    const kdf_part_t ikm[] = {{secret_in, 32U}, {secret_in + 32, 32U}};
    const kdf_part_t info[] = {{label, sizeof label - 1U}, {transcript_hash, KDF_HASH_BYTES}};

    secret_in[0] = (uint8_t)i;
    return kdf_hkdf(KATS->records[i].dk, 64U, ikm, 2U, info, 2U, ss, sizeof ss);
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

static void bench(const char *name, bool (*fn)(uint32_t))
{
    static uint32_t samples[BENCH_RUNS];
    bool ok = true;

    for (uint32_t i = 0; i < BENCH_RUNS; i++) {
        uint32_t start = board_cycles();
        bool good = fn(i);
        samples[i] = board_cycles() - start;
        ok = ok && good;
    }
    metrics_summary_t s = metrics_summarise(samples, BENCH_RUNS);

    telemetry_begin("bench");
    telemetry_str("name", name);
    telemetry_uint("runs", BENCH_RUNS);
    telemetry_uint("median", s.median);
    telemetry_uint("min", s.min);
    telemetry_uint("max", s.max);
    telemetry_uint("ok", ok ? 1U : 0U);
    send_line();
    all_passed = all_passed && ok;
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
        all_passed = bench_decaps(i) && all_passed;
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
    bench("mlkem_encaps", bench_encaps);
    bench("mlkem_decaps", bench_decaps);
    bench("transcript_hash", bench_transcript);
    bench("hkdf", bench_hkdf);
    bench("cmac_hw_sign", bench_hw_sign);
    bench("cmac_hw_verify", bench_hw_verify);
    bench("cmac_sw_sign", bench_sw_sign);
    bench("cmac_sw_verify", bench_sw_verify);
    stack("mlkem_encaps", stack_encaps);
    stack("mlkem_decaps", stack_decaps);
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
    report("cmac_sw", check_cmac_sw());
    report("cmac_hw", check_cmac_hw());
    report("cmac_match", check_cmac_match());
    report("mlkem", check_mlkem());
    report("mlkem_kat", check_mlkem_kats());
    if (kats_present()) {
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
