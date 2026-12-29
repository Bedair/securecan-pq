/* ML-KEM test program for one board: Keccak from XKCP against mlkem-native's portable C. Stays off the bus.
 *
 * tools/mlkem_test.py sends requests: one letter, a payload of fixed length, CRC-32. Each is answered with JSON lines,
 * the last one of type "done".
 *
 *   K E D C P S                   one test vector, see mlkem_check.h; it goes to both backends
 *   R  count (4)                   random runs: both backends must agree on everything
 *   T                              does the time depend on the data?
 *   B                              benchmarks and peak stack of both backends
 *
 * The vectors are public. The keys of the random runs never leave the chip: results are compared here. */
#include <string.h>

#include "board.h"
#include "cli.h"
#include "metrics.h"
#include "mlkem.h"
#include "mlkem_check.h"
#include "mlkem_native.h"
#include "mlkem_probe.h"
#include "port_cli.h"
#include "port_crypto.h"
#include "secmem.h"
#include "telemetry.h"

/* The same functions of the other library */
#include "mlkem_portable_names.h"
mlkem_status_t portable_keypair(uint8_t *ek, uint8_t *dk);
mlkem_status_t portable_encaps(uint8_t *ct, uint8_t *ss, const uint8_t *ek);
mlkem_status_t portable_decaps(uint8_t *ss, const uint8_t *ct, const uint8_t *dk);
int portable_native_keypair_derand(uint8_t *pk, uint8_t *sk, const uint8_t *coins);
int portable_native_enc_derand(uint8_t *ct, uint8_t *ss, const uint8_t *pk, const uint8_t *coins);
int portable_native_dec(uint8_t *ss, const uint8_t *ct, const uint8_t *sk);
int portable_native_check_pk(const uint8_t *pk);
int portable_native_check_sk(const uint8_t *sk);
#undef mlkem_keypair
#undef mlkem_encaps
#undef mlkem_decaps
#undef mlkem768_native_keypair_derand
#undef mlkem768_native_enc_derand
#undef mlkem768_native_dec
#undef mlkem768_native_check_pk
#undef mlkem768_native_check_sk

#define RUNS       100U
#define SEED_BYTES MLKEM_CHECK_SEED_BYTES
#define SHAT_BYTES 1152U /* FIPS 203: dk = s || ek || H(ek) || z */

static const mlkem_backend_t BACKENDS[2] = {
    {"xkcp", mlkem_keypair, mlkem_encaps, mlkem_decaps, mlkem768_native_keypair_derand, mlkem768_native_enc_derand,
     mlkem768_native_dec, mlkem768_native_check_pk, mlkem768_native_check_sk},
    {"portable", portable_keypair, portable_encaps, portable_decaps, portable_native_keypair_derand,
     portable_native_enc_derand, portable_native_dec, portable_native_check_pk, portable_native_check_sk}};

static mlkem_work_t work[2];

/* --- Requests --- */

static uint8_t request[1U + MLKEM_EK_BYTES + MLKEM_DK_BYTES + SEED_BYTES + 4U];
static volatile uint32_t received;

void cli_isr_received(uint8_t byte)
{
    if (received < sizeof request) {
        request[received] = byte;
        received++;
    }
}

static uint32_t payload_bytes(uint8_t op) { return op == 'R' ? 4U : mlkem_check_bytes(op); }

static uint32_t crc32(const uint8_t *data, uint32_t len)
{
    uint32_t crc = UINT32_MAX;

    for (uint32_t i = 0; i < len; i++) {
        crc ^= data[i];
        for (uint32_t bit = 0; bit < 8U; bit++) {
            crc = (crc >> 1) ^ (0xEDB88320U & (0U - (crc & 1U)));
        }
    }
    return ~crc;
}

static void send_line(void)
{
    (void)telemetry_end();
    for (uint32_t start = board_millis(); telemetry_free() < TELEMETRY_BUFFER - 1U || telemetry_port_busy();) {
        telemetry_poll();
        if (board_millis() - start > 50U) {
            break;
        }
    }
}

static void send_done(uint8_t op, bool ok)
{
    const char name[2] = {(char)op, '\0'};

    telemetry_begin("done");
    telemetry_str("op", name);
    telemetry_uint("ok", ok ? 1U : 0U);
    send_line();
}

/* --- Random runs --- */

static bool random_run(uint32_t i)
{
    static uint8_t coins[SEED_BYTES];
    static uint8_t m[32];
    static uint8_t changed[MLKEM_CT_BYTES];
    uint8_t place[4];
    bool ok = randombytes(coins, sizeof coins) == 0 && randombytes(m, sizeof m) == 0 &&
              randombytes(place, sizeof place) == 0;

    memset(work, 0, sizeof work);
    for (uint32_t b = 0; b < 2U; b++) {
        ok = BACKENDS[b].keypair_derand(work[b].ek, work[b].dk, coins) == 0 && ok;
        ok = BACKENDS[b].enc_derand(work[b].ct, work[b].ss, work[b].ek, m) == 0 && ok;
        ok = BACKENDS[b].dec(work[b].ss2, work[b].ct, work[b].dk) == 0 && ok;
        ok = memcmp(work[b].ss, work[b].ss2, MLKEM_SS_BYTES) == 0 && ok;
    }
    ok = memcmp(&work[0], &work[1], sizeof work[0]) == 0 && ok;

    /* A wrong ciphertext: one bit changed, or all of it random. Both must give the same other secret. */
    memcpy(changed, work[0].ct, sizeof changed);
    if (i % 4U == 3U) {
        ok = randombytes(changed, sizeof changed) == 0 && ok;
    } else {
        changed[(place[0] | (uint32_t)place[1] << 8) % sizeof changed] ^= (uint8_t)(1U << (place[2] & 7U));
    }
    for (uint32_t b = 0; b < 2U; b++) {
        ok = BACKENDS[b].dec(work[b].ss2, changed, work[b].dk) == 0 && ok;
    }
    ok = memcmp(work[0].ss2, work[1].ss2, MLKEM_SS_BYTES) == 0 &&
         memcmp(work[0].ss, work[0].ss2, MLKEM_SS_BYTES) != 0 && ok;
    secmem_zero(coins, sizeof coins);
    secmem_zero(m, sizeof m);
    return ok;
}

static bool random_runs(uint32_t count)
{
    uint32_t failed = 0;
    uint32_t first = UINT32_MAX;

    for (uint32_t i = 0; i < count; i++) {
        if (!random_run(i)) {
            first = failed == 0U ? i : first;
            failed++;
        }
        if ((i + 1U) % 250U == 0U || i + 1U == count) {
            telemetry_begin("random");
            telemetry_uint("runs", i + 1U);
            telemetry_uint("failed", failed);
            telemetry_uint("first", first);
            send_line();
        }
    }
    return failed == 0U && count > 0U;
}

/* --- Time against data: everything without interrupts --- */

typedef struct {
    uint32_t least;
    uint32_t most;
} span_t;

static void add_time(span_t *s, uint32_t cycles)
{
    s->least = cycles < s->least ? cycles : s->least;
    s->most = cycles > s->most ? cycles : s->most;
}

static void send_span(const char *backend, const char *what, uint32_t runs, span_t s)
{
    telemetry_begin("time");
    telemetry_str("backend", backend);
    telemetry_str("what", what);
    telemetry_uint("runs", runs);
    telemetry_uint("min", s.least);
    telemetry_uint("max", s.most);
    send_line();
}

/* xorshift32, started by the TRNG: fast, and good enough to vary what is measured. Never used for a key. */
static bool fill_words(uint32_t *words, uint32_t count)
{
    uint32_t x = 0;
    bool ok = randombytes((uint8_t *)&x, sizeof x) == 0;

    x |= 1U;
    for (uint32_t i = 0; i < count; i++) {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        words[i] = x;
    }
    return ok;
}

/* Random data; the first ones all zero, all one, and both in turn. */
static bool fill(uint32_t buffer[PROBE_WORDS], uint32_t kind)
{
    bool ok = fill_words(buffer, PROBE_WORDS);

    if (kind < 3U) {
        for (uint32_t i = 0; i < PROBE_WORDS; i++) {
            buffer[i] = kind == 1U || (kind == 2U && i % 2U == 0U) ? UINT32_MAX : 0U;
        }
    }
    return ok;
}

static bool time_probes(void)
{
    static uint32_t input[PROBE_WORDS];
    static uint32_t buffer[PROBE_WORDS];
    bool ok = true;

    for (uint32_t n = 0; n < PROBE_COUNT; n++) {
        span_t s = {UINT32_MAX, 0};

        for (uint32_t i = 0; i < 1000U; i++) {
            ok = fill(input, i) && ok;
            __asm__ volatile("cpsid i" : : : "memory");
            for (uint32_t pass = 0; pass < 2U; pass++) { /* The first one fills the instruction cache */
                memcpy(buffer, input, sizeof buffer);
                uint32_t start = board_cycles();
                PROBES[n].run(buffer);
                uint32_t cycles = board_cycles() - start;
                if (pass == 1U) {
                    add_time(&s, cycles);
                }
            }
            __asm__ volatile("cpsie i" : : : "memory");
        }
        send_span("xkcp", PROBES[n].name, 1000U, s);
    }
    return ok;
}

static uint32_t time_decaps(const mlkem_backend_t *b, const uint8_t *ct, const uint8_t *dk, bool *ok)
{
    uint32_t cycles = 0;

    __asm__ volatile("cpsid i" : : : "memory");
    for (uint32_t pass = 0; pass < 2U; pass++) {
        uint32_t start = board_cycles();
        int rc = b->dec(work[0].ss, ct, dk);
        cycles = board_cycles() - start;
        *ok = rc == 0 && *ok;
    }
    __asm__ volatile("cpsie i" : : : "memory");
    return cycles;
}

/* One public key throughout: its matrix is sampled in a time that depends on the public seed, and may. */
static bool time_operations(const mlkem_backend_t *b)
{
    static uint8_t dk[MLKEM_DK_BYTES];
    mlkem_work_t *w = &work[0];
    uint8_t m[32];
    span_t encaps = {UINT32_MAX, 0};
    span_t genuine = {UINT32_MAX, 0};
    span_t wrong = {UINT32_MAX, 0};
    span_t keys = {UINT32_MAX, 0};
    bool ok = b->keypair(w->ek, w->dk) == MLKEM_OK;

    for (uint32_t i = 0; i < RUNS; i++) {
        ok = randombytes(m, sizeof m) == 0 && ok;
        __asm__ volatile("cpsid i" : : : "memory");
        for (uint32_t pass = 0; pass < 2U; pass++) {
            uint32_t start = board_cycles();
            int rc = b->enc_derand(w->ct, w->ss, w->ek, m);
            uint32_t cycles = board_cycles() - start;
            ok = rc == 0 && ok;
            if (pass == 1U) {
                add_time(&encaps, cycles);
            }
        }
        __asm__ volatile("cpsie i" : : : "memory");
        add_time(&genuine, time_decaps(b, w->ct, w->dk, &ok));
        if (i % 2U == 0U) {
            w->ct[i] ^= 1U;
        } else {
            ok = randombytes(w->ct, sizeof w->ct) == 0 && ok;
        }
        add_time(&wrong, time_decaps(b, w->ct, w->dk, &ok));
        /* Another secret vector and another z beside the same public key */
        memcpy(dk, w->dk, sizeof dk);
        if (i == 0U || i == 1U) {
            memset(dk, i == 0U ? 0x00 : 0xFF, SHAT_BYTES);
        } else {
            ok = randombytes(dk, SHAT_BYTES) == 0 && ok;
        }
        ok = randombytes(dk + sizeof dk - 32U, 32U) == 0 && ok;
        add_time(&keys, time_decaps(b, w->ct, dk, &ok));
    }
    secmem_zero(dk, sizeof dk);
    secmem_zero(m, sizeof m);
    send_span(b->name, "encaps, different messages", RUNS, encaps);
    send_span(b->name, "decaps, genuine ciphertexts", RUNS, genuine);
    send_span(b->name, "decaps, wrong ciphertexts", RUNS, wrong);
    send_span(b->name, "decaps, different secret keys", RUNS, keys);
    return ok;
}

/* --- Benchmarks, as in crypto_main.c: a new key pair in every run --- */

static const mlkem_backend_t *now;
static bool all_ok;

static void run_keypair(void) { all_ok = now->keypair(work[0].ek, work[0].dk) == MLKEM_OK && all_ok; }
static void run_encaps(void) { all_ok = now->encaps(work[0].ct, work[0].ss, work[0].ek) == MLKEM_OK && all_ok; }
static void run_decaps(void)
{
    all_ok = now->decaps(work[0].ss2, work[0].ct, work[0].dk) == MLKEM_OK &&
             memcmp(work[0].ss, work[0].ss2, MLKEM_SS_BYTES) == 0 && all_ok;
}

static bool benchmarks(void)
{
    static const struct {
        const char *name;
        void (*run)(void);
    } OPERATIONS[] = {{"keypair", run_keypair}, {"encaps", run_encaps}, {"decaps", run_decaps}};
    static uint32_t samples[3][RUNS];

    all_ok = true;
    for (uint32_t b = 0; b < 2U; b++) {
        now = &BACKENDS[b];
        for (uint32_t i = 0; i < RUNS; i++) {
            for (uint32_t op = 0; op < 3U; op++) {
                uint32_t start = board_cycles();
                OPERATIONS[op].run();
                samples[op][i] = board_cycles() - start;
            }
        }
        for (uint32_t op = 0; op < 3U; op++) {
            metrics_summary_t s = metrics_summarise(samples[op], RUNS);

            telemetry_begin("bench");
            telemetry_str("backend", now->name);
            telemetry_str("name", OPERATIONS[op].name);
            telemetry_uint("runs", RUNS);
            telemetry_uint("median", s.median);
            telemetry_uint("min", s.min);
            telemetry_uint("max", s.max);
            telemetry_uint("stack", board_stack_peak(OPERATIONS[op].run));
            send_line();
        }
    }
    return all_ok;
}

/* --- Main loop --- */

static void serve(void)
{
    uint8_t op = request[0];
    const uint8_t *payload = request + 1;
    uint32_t len = 1U + payload_bytes(op);
    uint32_t sent;
    bool ok = true;

    memcpy(&sent, request + len, sizeof sent);
    if (sent != crc32(request, len)) {
        op = '?';
        ok = false;
    } else if (op == 'R') {
        uint32_t count;

        memcpy(&count, payload, sizeof count);
        ok = random_runs(count);
    } else if (op == 'T') {
        ok = time_probes();
        ok = time_operations(&BACKENDS[0]) && ok;
        ok = time_operations(&BACKENDS[1]) && ok;
    } else if (op == 'B') {
        ok = benchmarks();
    } else {
        for (uint32_t b = 0; b < 2U; b++) {
            ok = mlkem_check(&BACKENDS[b], &work[0], op, payload) && ok;
        }
    }
    secmem_zero(work, sizeof work);
    received = 0; /* The PC sends the next one after the answer */
    send_done(op, ok);
}

int main(void)
{
    bool ok;

    board_init();
    telemetry_init("M");
    ok = port_crypto_init() && port_cli_start();
    telemetry_begin("start");
    telemetry_uint("init", ok ? 1U : 0U);
    telemetry_uint("hz", board_core_hz());
    send_line();
    for (;;) {
        static uint32_t seen;
        static uint32_t since;
        uint32_t count = received;

        if (count != seen) {
            seen = count;
            since = board_millis();
        } else if (count > 0U && board_millis() - since > 500U) {
            received = 0; /* The rest did not come */
        }
        if (count > 0U && count >= 1U + payload_bytes(request[0]) + 4U) {
            serve();
        }
        board_blink(500U);
    }
}
