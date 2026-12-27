/* Both nodes of the handshake over a simulated CAN bus, with real ML-KEM, X25519, HKDF and CMAC. */
#include <string.h>

#include "check.h"
#include "cmac_sw.h"
#include "handshake.h"
#include "mlkem_native.h"
#include "test_only_aes.h"
#include "test_only_rng.h"
#include "test_only_sha256.h"

#define STEP_US  50U
#define FRAME_US 350U

enum { A, B };

static uint8_t ek[2][MLKEM_EK_BYTES];
static uint8_t dk[2][MLKEM_DK_BYTES];
static uint8_t other_ek[MLKEM_EK_BYTES];
static uint8_t other_dk[MLKEM_DK_BYTES];
static uint8_t x_secret[3][X25519_BYTES]; /* Node A, node B, somebody else */
static uint8_t x_public[3][X25519_BYTES];

typedef struct {
    hs_t hs;
    isotp_t tp;
    can_frame_t queued;
    bool pending;
    bool off; /* The node is not running */
    uint32_t reports;
    hs_report_t last;
    hs_result_t results[8];
} node_t;

static node_t node[2];
static uint32_t now;
static int sending;
static uint32_t bus_free_at;

/* Sees every complete message on the bus, as an attacker with a recorder would. */
static isotp_t tap[2];
static struct {
    uint8_t data[HS_CT_A_LEN];
    size_t len;
} recorded[HS_MSG_CONFIRM_B + 1U];
static bool recording;
static bool idle_time; /* The nodes find time for hs_idle_work() */

/* Changes or loses (returns false) the given data frame of a message. */
static struct {
    int from;          /* -1: nothing */
    uint8_t message;   /* Message type */
    uint32_t frame;    /* 0 = first frame */
    uint32_t byte;     /* Of the frame, header included */
    bool lose;
    uint32_t times;    /* Number of attempts to disturb */
} fault;
static uint8_t current_message[2];
static uint32_t current_frame[2];

static uint32_t cycles(void) { return now * 144U; }

static bool send_from(int n, const can_frame_t *frame)
{
    if (node[n].pending) {
        return false;
    }
    node[n].queued = *frame;
    node[n].pending = true;
    return true;
}
static bool send_a(const can_frame_t *f) { return send_from(A, f); }
static bool send_b(const can_frame_t *f) { return send_from(B, f); }
static bool idle_a(void) { return !node[A].pending; }
static bool idle_b(void) { return !node[B].pending; }
static bool send_nothing(const can_frame_t *f) { (void)f; return true; }
static bool idle_always(void) { return true; }

static void power_up(int n)
{
    const isotp_config_t bus[2] = {{send_a, idle_a, 0x700, 0x701, 0, 0},
                                   {send_b, idle_b, 0x701, 0x700, 0, 0}};
    const hs_config_t config = {n == A, dk[n], ek[1 - n], x_secret[n], x_public[1 - n], &node[n].tp, cycles};

    memset(&node[n], 0, sizeof node[n]);
    isotp_init(&node[n].tp, &bus[n]);
    hs_init(&node[n].hs, &config);
}

/* Other static X25519 keys in the key page of node n. */
static void use_x25519_keys(int n, const uint8_t *own, const uint8_t *peer)
{
    hs_config_t config = node[n].hs.config;

    config.own_x = own;
    config.peer_x = peer;
    hs_init(&node[n].hs, &config);
}

static void init(void)
{
    power_up(A);
    power_up(B);
    for (int n = A; n <= B; n++) {
        const isotp_config_t t = {send_nothing, idle_always, 0x7FF, n == A ? 0x700 : 0x701, 0, 0};
        isotp_init(&tap[n], &t);
    }
    fault.from = -1;
    recording = false;
    idle_time = true;
    sending = -1;
    now = UINT32_MAX - 30000U; /* The clock wraps during the first handshake */
    test_only_rng_fail_once(0);
    test_only_rng_set_failure(false);
    test_only_hash_fails = false;
    test_only_aes_blocks_until_fault = UINT32_MAX;
}

static bool disturbed(int from, can_frame_t *frame)
{
    uint8_t type = frame->data[0] >> 4;

    if (type == 3U) {
        return false; /* Flow control */
    }
    if (type == 2U) {
        current_frame[from]++;
    } else {
        current_frame[from] = 0;
        current_message[from] = type == 0U && frame->data[0] != 0U ? frame->data[1] : frame->data[2];
    }
    if (from != fault.from || current_message[from] != fault.message ||
        current_frame[from] != fault.frame || fault.times == 0U) {
        return false;
    }
    fault.times--;
    if (!fault.lose) {
        frame->data[fault.byte] ^= 0x04U;
    }
    return fault.lose;
}

static void listen(int from, const can_frame_t *frame)
{
    size_t len;
    const uint8_t *msg;

    (void)isotp_handle_frame(&tap[from], frame, now);
    isotp_poll(&tap[from], now);
    msg = isotp_received(&tap[from], &len);
    if (msg != NULL) {
        if (recording && msg[0] <= HS_MSG_CONFIRM_B) {
            memcpy(recorded[msg[0]].data, msg, len);
            recorded[msg[0]].len = len;
        }
        isotp_release(&tap[from], now);
    }
}

static void run(uint32_t us)
{
    for (uint32_t t = 0; t < us; t += STEP_US) {
        now += STEP_US;
        if (sending >= 0 && now == bus_free_at) {
            int from = sending;
            can_frame_t frame = node[from].queued;

            sending = -1;
            node[from].pending = false;
            listen(from, &frame);
            if (!disturbed(from, &frame) && !node[1 - from].off) {
                (void)isotp_handle_frame(&node[1 - from].tp, &frame, now);
            }
        }
        for (int n = A; n <= B; n++) {
            if (node[n].off) {
                continue;
            }
            hs_poll(&node[n].hs, now);
            isotp_poll(&node[n].tp, now);
            if (idle_time) {
                (void)hs_idle_work(&node[n].hs);
            }
            if (hs_take_report(&node[n].hs, &node[n].last)) {
                node[n].results[node[n].reports++ % 8U] = node[n].last.result;
            }
            if (sending < 0 && node[n].pending) {
                sending = n;
                bus_free_at = now + FRAME_US;
            }
        }
    }
}

static bool all_zero(const void *data, size_t len)
{
    const uint8_t *p = data;
    for (size_t i = 0; i < len; i++) {
        if (p[i] != 0U) {
            return false;
        }
    }
    return true;
}

/* Nothing secret is left of an attempt, whatever its result. */
static void check_wiped(int n)
{
    const hs_t *hs = &node[n].hs;
    CHECK(all_zero(hs->x_own, sizeof hs->x_own));
    CHECK(all_zero(hs->ss_1, sizeof hs->ss_1));
    CHECK(all_zero(hs->ss_e, sizeof hs->ss_e));
    CHECK(all_zero(&hs->pending, sizeof hs->pending));
    CHECK(all_zero(hs->transcript_hash, sizeof hs->transcript_hash));
}

static bool same_session(void)
{
    const cmac_hw_t *a = hs_session(&node[A].hs);
    const cmac_hw_t *b = hs_session(&node[B].hs);
    return a != NULL && b != NULL && memcmp(a->key, b->key, sizeof a->key) == 0;
}

static void expect_confirmed(uint32_t attempts_a)
{
    for (int n = A; n <= B; n++) {
        CHECK(node[n].last.result == HS_OK && node[n].last.session == node[n].hs.session_count);
        check_wiped(n);
    }
    CHECK(node[A].last.attempts == attempts_a);
    CHECK(same_session());
}

static void test_normal(void)
{
    uint32_t old_key[8];

    init();
    CHECK(hs_session(&node[A].hs) == NULL && hs_session(&node[B].hs) == NULL);
    CHECK(!hs_start(&node[B].hs, now));
    CHECK(hs_start(&node[A].hs, now));
    run(100000);
    expect_confirmed(1);
    CHECK(node[A].reports == 1U && node[B].reports == 1U);
    /* Node A also counts the REQUEST that node B sent when it started. */
    CHECK(node[A].last.frames == 43U && node[B].last.frames == 42U);
    for (int n = A; n <= B; n++) {
        CHECK(node[n].last.send_cycles[0] > 0U && node[n].last.send_cycles[1] > 0U);
        CHECK((node[n].last.send_cycles[2] > 0U) == (n == A));
        CHECK(node[n].last.total_us > 10000U && node[n].last.total_us < 40000U);
    }

    /* A rekey: both nodes keep the session until the new one is confirmed. */
    memcpy(old_key, hs_session(&node[A].hs)->key, sizeof old_key);
    CHECK(hs_start(&node[A].hs, now));
    run(10000);
    CHECK(node[A].hs.phase == HS_RUNNING && !hs_idle(&node[A].hs));
    CHECK(same_session() && memcmp(old_key, hs_session(&node[A].hs)->key, sizeof old_key) == 0);
    run(90000);
    expect_confirmed(1);
    CHECK(node[A].last.session == 2U && hs_session_number(&node[A].hs) == 2U && hs_idle(&node[A].hs));
    CHECK(node[A].last.frames == 42U && node[B].last.frames == 42U);
    CHECK(memcmp(old_key, hs_session(&node[A].hs)->key, sizeof old_key) != 0);

    run(5000000); /* Then nothing more happens */
    CHECK(node[A].reports == 2U && node[B].reports == 2U);

    hs_stop(&node[A].hs);
    CHECK(hs_session(&node[A].hs) == NULL && all_zero(&node[A].hs.session, sizeof(cmac_hw_t)));
}

/* The messages, the session key and both tags, recomputed from the specification. The X25519 secrets come
 * from Monocypher's ladder too, but from the private keys of the side that did not compute them here. */
static void test_specification(void)
{
    static uint8_t joined[49 + 1153 + 1089];
    uint8_t ikm[4][32];
    uint8_t salt[16 + 32];
    uint8_t info[15 + 32];
    uint8_t input[33];
    uint8_t key[32];
    uint8_t tag[8];
    uint8_t x_a[32];
    cmac_sw_t cmac;

    init();
    recording = true;
    CHECK(hs_start(&node[A].hs, now));
    memcpy(x_a, node[A].hs.x_own, sizeof x_a); /* The node wipes it when CT_A arrives */
    CHECK(!all_zero(x_a, sizeof x_a));
    run(100000);
    expect_confirmed(1);
    CHECK(recorded[1].len == 49U && recorded[2].len == 1153U && recorded[3].len == 1089U);
    CHECK(recorded[4].len == 9U && recorded[5].len == 9U);

    CHECK(mlkem_decaps(ikm[0], &recorded[2].data[1], dk[A]) == MLKEM_OK);
    CHECK(mlkem_decaps(ikm[1], &recorded[3].data[1], dk[B]) == MLKEM_OK);
    CHECK(x25519_shared(ikm[2], x_a, &recorded[2].data[1 + 1088 + 32]));
    CHECK(x25519_shared(ikm[3], x_secret[B], x_public[A]));
    memcpy(joined, recorded[1].data, 49);
    memcpy(joined + 49, recorded[2].data, 1153);
    memcpy(joined + 49 + 1153, recorded[3].data, 1089);
    memcpy(salt, &recorded[1].data[1], 16);
    memcpy(salt + 16, &recorded[2].data[1 + 1088], 32);
    memcpy(info, "SecureCAN-PQ v2", 15);
    CHECK(kdf_sha256(&(kdf_part_t){joined, sizeof joined}, 1, info + 15));
    CHECK(kdf_hkdf(salt, 48, &(kdf_part_t){ikm, 128}, 1, &(kdf_part_t){info, 47}, 1, key, 32));
    CHECK(cmac_sw_init(&cmac, key));
    memcpy(input + 1, info + 15, 32);
    input[0] = 'A';
    CHECK(cmac_sw_sign(&cmac, input, 33, tag, 8) && memcmp(tag, &recorded[4].data[1], 8) == 0);
    input[0] = 'B';
    CHECK(cmac_sw_sign(&cmac, input, 33, tag, 8) && memcmp(tag, &recorded[5].data[1], 8) == 0);

    /* Each of the four secrets matters: with any one changed, the tag is another. */
    for (size_t i = 0; i < 4U; i++) {
        ikm[i][0] ^= 1U;
        CHECK(kdf_hkdf(salt, 48, &(kdf_part_t){ikm, 128}, 1, &(kdf_part_t){info, 47}, 1, key, 32));
        CHECK(cmac_sw_init(&cmac, key) && cmac_sw_sign(&cmac, input, 33, tag, 8));
        CHECK(memcmp(tag, &recorded[5].data[1], 8) != 0);
        ikm[i][0] ^= 1U;
    }
}

/* Three attempts fail; both nodes stay without a session. */
static void expect_never_confirmed(hs_result_t a, hs_result_t b)
{
    CHECK(hs_start(&node[A].hs, now));
    run(2900000);
    CHECK(node[A].reports == 2U && node[A].hs.attempts == 3U);
    CHECK(node[B].reports == 3U);
    CHECK(node[A].results[0] == a && node[A].results[1] == a);
    CHECK(node[B].results[0] == b && node[B].results[1] == b && node[B].results[2] == b);
    CHECK(hs_session(&node[A].hs) == NULL && hs_session(&node[B].hs) == NULL);
    check_wiped(B);
}

static void test_wrong_static_key(void)
{
    /* Wrong peer key at A, wrong peer key at B, then nodes that hold another private key. */
    init();
    node[A].hs.config.peer_ek = other_ek;
    expect_never_confirmed(HS_TIMEOUT, HS_BAD_CONFIRM);
    init();
    node[B].hs.config.peer_ek = other_ek;
    expect_never_confirmed(HS_TIMEOUT, HS_BAD_CONFIRM);
    init();
    node[A].hs.config.own_dk = other_dk;
    expect_never_confirmed(HS_TIMEOUT, HS_BAD_CONFIRM);
    init();
    node[B].hs.config.own_dk = other_dk;
    expect_never_confirmed(HS_TIMEOUT, HS_BAD_CONFIRM);
    /* The same for X25519: the right ML-KEM keys alone are not enough. */
    init();
    use_x25519_keys(A, x_secret[A], x_public[2]);
    expect_never_confirmed(HS_TIMEOUT, HS_BAD_CONFIRM);
    init();
    use_x25519_keys(B, x_secret[B], x_public[2]);
    expect_never_confirmed(HS_TIMEOUT, HS_BAD_CONFIRM);
    init();
    use_x25519_keys(A, x_secret[2], x_public[B]);
    expect_never_confirmed(HS_TIMEOUT, HS_BAD_CONFIRM);
    init();
    use_x25519_keys(B, x_secret[2], x_public[A]);
    expect_never_confirmed(HS_TIMEOUT, HS_BAD_CONFIRM);
}

/* One bit changed in transit, once. The attempt fails, the next one succeeds. */
static void test_changed_messages(void)
{
    static const struct {
        int from;
        uint8_t message;
        uint32_t frame;
        uint32_t byte;
        hs_result_t a;
        hs_result_t b;
    } cases[] = {
        {A, HS_MSG_HELLO, 0, 10, HS_TIMEOUT, HS_BAD_CONFIRM},      /* nonce_A */
        {B, HS_MSG_CT_A, 0, 3, HS_TIMEOUT, HS_BAD_CONFIRM},        /* ct_A, first byte */
        {B, HS_MSG_CT_A, 9, 20, HS_TIMEOUT, HS_BAD_CONFIRM},       /* ct_A, in the middle */
        {A, HS_MSG_HELLO, 0, 19, HS_TIMEOUT, HS_BAD_CONFIRM},      /* X_A, first byte */
        {A, HS_MSG_HELLO, 0, 50, HS_TIMEOUT, HS_BAD_CONFIRM},      /* X_A, last byte */
        {B, HS_MSG_CT_A, 17, 18, HS_TIMEOUT, HS_BAD_CONFIRM},      /* ct_A, last byte */
        {B, HS_MSG_CT_A, 17, 19, HS_TIMEOUT, HS_BAD_CONFIRM},      /* nonce_B, first byte */
        {B, HS_MSG_CT_A, 18, 20, HS_TIMEOUT, HS_BAD_CONFIRM},      /* X_B, last byte */
        {A, HS_MSG_CT_B, 0, 3, HS_TIMEOUT, HS_BAD_CONFIRM},        /* ct_B, first byte */
        {A, HS_MSG_CT_B, 8, 63, HS_TIMEOUT, HS_BAD_CONFIRM},       /* ct_B, in the middle */
        {A, HS_MSG_CT_B, 17, 19, HS_TIMEOUT, HS_BAD_CONFIRM},      /* ct_B, last byte */
        {A, HS_MSG_CONFIRM_A, 0, 9, HS_TIMEOUT, HS_BAD_CONFIRM},   /* Tag, last byte in 10 */
        {B, HS_MSG_CONFIRM_B, 0, 4, HS_BAD_CONFIRM, HS_OK},
    };

    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        init();
        fault.from = cases[i].from;
        fault.message = cases[i].message;
        fault.frame = cases[i].frame;
        fault.byte = cases[i].byte;
        fault.lose = false;
        fault.times = 1;
        CHECK(hs_start(&node[A].hs, now));
        run(900000);
        CHECK(fault.times == 0U);
        CHECK(node[B].reports == 1U && node[B].results[0] == cases[i].b);
        CHECK(hs_session(&node[A].hs) == NULL);
        CHECK((hs_session(&node[B].hs) != NULL) == (cases[i].b == HS_OK));
        run(200000);
        CHECK(node[A].results[0] == cases[i].a);
        expect_confirmed(2);
    }
}

/* Ephemeral private keys and shared secrets are gone as soon as the session key exists, before the
 * confirmations, and also when an attempt is given up half-way. */
static void test_early_wipe(void)
{
    bool a_derived = false;
    bool b_derived = false;

    init();
    CHECK(hs_start(&node[A].hs, now));
    CHECK(!all_zero(node[A].hs.x_own, X25519_BYTES));
    for (uint32_t t = 0; t < 100000U; t += STEP_US) {
        run(STEP_US);
        if (node[A].hs.pending.ready) {
            a_derived = true;
            CHECK(all_zero(node[A].hs.x_own, X25519_BYTES));
        }
        if (node[B].hs.pending.ready) {
            b_derived = true;
            CHECK(all_zero(node[B].hs.ss_1, MLKEM_SS_BYTES) && all_zero(node[B].hs.ss_e, X25519_BYTES));
        }
        CHECK(all_zero(node[B].hs.x_own, X25519_BYTES)); /* Node B never stores its own */
    }
    CHECK(a_derived && b_derived);
    expect_confirmed(1);

    init();
    node[B].off = true;
    CHECK(hs_start(&node[A].hs, now));
    run(5000);
    CHECK(!all_zero(node[A].hs.x_own, X25519_BYTES));
    hs_stop(&node[A].hs);
    check_wiped(A);
}

static bool nothing_prepared(const hs_t *hs)
{
    return !hs->x_next_ready && all_zero(hs->x_next, X25519_BYTES) &&
           all_zero(hs->x_next_public, X25519_BYTES);
}

/* ss_s is computed once, and a key pair for each handshake ahead of it. */
static void test_prepared(void)
{
    uint8_t expected[X25519_BYTES];
    uint8_t next[2][X25519_BYTES];

    init();
    recording = true;
    CHECK(x25519_shared(expected, x_secret[A], x_public[B]));
    CHECK(memcmp(node[A].hs.ss_s, expected, sizeof expected) == 0);
    CHECK(memcmp(node[B].hs.ss_s, expected, sizeof expected) == 0);
    CHECK(!hs_idle_work(&node[A].hs) || node[A].hs.x_next_ready);
    for (uint32_t i = 0; i < 4U; i++) {
        run(1000);
        for (int n = A; n <= B; n++) {
            CHECK(node[n].hs.x_next_ready && !hs_idle_work(&node[n].hs));
            CHECK(!all_zero(node[n].hs.x_next, X25519_BYTES));
            memcpy(next[n], node[n].hs.x_next_public, X25519_BYTES);
        }
        CHECK(hs_start(&node[A].hs, now));
        CHECK(nothing_prepared(&node[A].hs));
        while (hs_running(&node[A].hs)) {
            run(STEP_US);
            /* Never while a handshake is under way */
            CHECK(!hs_running(&node[A].hs) || nothing_prepared(&node[A].hs));
            CHECK(!hs_running(&node[B].hs) || nothing_prepared(&node[B].hs));
        }
        run(1000);
        expect_confirmed(1);
        CHECK(node[A].last.prepared && node[B].last.prepared);
        /* The keys sent are the prepared ones, and the next ones are new. */
        CHECK(memcmp(&recorded[HS_MSG_HELLO].data[17], next[A], X25519_BYTES) == 0);
        CHECK(memcmp(&recorded[HS_MSG_CT_A].data[1121], next[B], X25519_BYTES) == 0);
        for (int n = A; n <= B; n++) {
            CHECK(node[n].hs.x_next_ready);
            CHECK(memcmp(node[n].hs.x_next_public, next[n], X25519_BYTES) != 0);
            CHECK(memcmp(node[n].hs.ss_s, expected, sizeof expected) == 0);
        }
    }

    /* No time to prepare: the same handshake, with the key pairs made when they are needed. */
    init();
    idle_time = false;
    for (uint32_t i = 0; i < 2U; i++) {
        CHECK(hs_start(&node[A].hs, now));
        run(100000);
        expect_confirmed(1);
        CHECK(!node[A].last.prepared && !node[B].last.prepared);
        CHECK(nothing_prepared(&node[A].hs) && nothing_prepared(&node[B].hs));
    }

    /* A failed attempt uses its key pair up as well. */
    init();
    run(1000);
    node[B].off = true;
    memcpy(next[A], node[A].hs.x_next_public, X25519_BYTES);
    CHECK(hs_start(&node[A].hs, now));
    CHECK(memcmp(&node[A].hs.hello[17], next[A], X25519_BYTES) == 0);
    run(1500000);
    CHECK(node[A].results[0] == HS_TIMEOUT && !all_zero(node[A].hs.x_own, X25519_BYTES));
    CHECK(memcmp(&node[A].hs.hello[17], next[A], X25519_BYTES) != 0);

    /* No random numbers in idle time: one try, and the next handshake makes its own key pair. */
    init();
    test_only_rng_set_failure(true);
    run(1000);
    CHECK(nothing_prepared(&node[A].hs) && nothing_prepared(&node[B].hs));
    CHECK(!hs_idle_work(&node[A].hs));
    test_only_rng_set_failure(false);
    CHECK(hs_start(&node[A].hs, now));
    run(100000);
    expect_confirmed(1);
    CHECK(!node[A].last.prepared && node[A].hs.x_next_ready);

    /* The key page is replaced or damaged: nothing derived from it is left, and no new session. */
    hs_forget_static(&node[A].hs);
    CHECK(all_zero(node[A].hs.ss_s, X25519_BYTES) && nothing_prepared(&node[A].hs));
    CHECK(!hs_idle_work(&node[A].hs) && same_session());
    CHECK(hs_start(&node[A].hs, now));
    run(100000);
    CHECK(node[A].last.result == HS_ERR_KEY && same_session());
    check_wiped(A);
    CHECK(node[B].hs.x_next_ready || hs_running(&node[B].hs));
    hs_stop(&node[B].hs);
    CHECK(all_zero(node[B].hs.ss_s, X25519_BYTES) && nothing_prepared(&node[B].hs));
    CHECK(!hs_idle_work(&node[B].hs));

    /* Without keys there is nothing to prepare. */
    use_x25519_keys(B, NULL, NULL);
    CHECK(!hs_idle_work(&node[B].hs) && all_zero(node[B].hs.ss_s, X25519_BYTES));
}

/* The time in which node A must send no application frame: from CONFIRM_A to CONFIRM_B. A frame it hands
 * over at any other moment reaches node B before CONFIRM_A, or is one of the new session. */
static void test_switching(void)
{
    uint32_t held = 0;

    init();
    CHECK(!hs_peer_switching(&node[A].hs, now));
    CHECK(hs_start(&node[A].hs, now));
    for (uint32_t t = 0; t < 100000U; t += STEP_US) {
        uint32_t before = hs_session_number(&node[B].hs);
        bool a_was_old = hs_session_number(&node[A].hs) == 0U;
        bool switching;

        run(STEP_US);
        switching = hs_peer_switching(&node[A].hs, now);
        held += switching ? 1U : 0U;
        CHECK(!hs_peer_switching(&node[B].hs, now));
        CHECK(!switching || node[A].hs.sent >= 2U); /* CT_B has left */
        if (hs_session_number(&node[B].hs) == 1U && hs_session_number(&node[A].hs) == 0U) {
            CHECK(switching); /* Node B has changed over, node A has not */
        }
        CHECK(before == 0U || !a_was_old || switching || hs_session_number(&node[A].hs) == 1U);
    }
    CHECK(held > 0U);
    expect_confirmed(1);
    CHECK(!hs_peer_switching(&node[A].hs, now));

    /* CONFIRM_B is lost: node A must go on with the old session long before the fail-safe time. */
    init();
    fault.from = B;
    fault.message = HS_MSG_CONFIRM_B;
    fault.frame = 0;
    fault.lose = true;
    fault.times = 1;
    CHECK(hs_start(&node[A].hs, now));
    held = 0;
    for (uint32_t t = 0; t < 500000U; t += STEP_US) {
        run(STEP_US);
        held += hs_peer_switching(&node[A].hs, now) ? STEP_US : 0U;
    }
    CHECK(hs_running(&node[A].hs) && !hs_peer_switching(&node[A].hs, now));
    CHECK(held > HS_SWITCH_US - 2U * STEP_US && held <= HS_SWITCH_US);
}

/* Every frame of every message lost once: the next attempt succeeds. */
static void test_lost_messages(void)
{
    static const struct {
        int from;
        uint8_t message;
        uint32_t frames;
    } messages[] = {{A, HS_MSG_HELLO, 1},
                    {B, HS_MSG_CT_A, 19},
                    {A, HS_MSG_CT_B, 18},
                    {A, HS_MSG_CONFIRM_A, 1},
                    {B, HS_MSG_CONFIRM_B, 1}};

    for (size_t i = 0; i < sizeof messages / sizeof messages[0]; i++) {
        for (uint32_t frame = 0; frame < messages[i].frames; frame += 1U) {
            init();
            fault.from = messages[i].from;
            fault.message = messages[i].message;
            fault.frame = frame;
            fault.lose = true;
            fault.times = 1;
            CHECK(hs_start(&node[A].hs, now));
            run(1000000);
            CHECK(fault.times == 0U && !same_session());
            run(100000);
            expect_confirmed(2);
            CHECK(node[A].results[0] == HS_TIMEOUT);
        }
    }
}

/* An attacker replays node A's messages of an earlier session to node B. */
static void replay(uint8_t type)
{
    CHECK(isotp_send(&node[A].tp, recorded[type].data, recorded[type].len, now));
}

static void test_replay(void)
{
    uint32_t key[8];
    uint8_t old_ct_a[HS_CT_A_LEN];
    uint32_t sessions;

    init();
    recording = true;
    CHECK(hs_start(&node[A].hs, now));
    run(100000);
    expect_confirmed(1);
    memcpy(old_ct_a, recorded[HS_MSG_CT_A].data, sizeof old_ct_a);
    CHECK(hs_start(&node[A].hs, now)); /* The session under attack */
    recording = false;
    run(100000);
    expect_confirmed(1);
    memcpy(key, hs_session(&node[B].hs)->key, sizeof key);
    sessions = node[B].hs.session_count;

    recording = true; /* Of node B's answer; the replayed messages are the same again */
    hs_stop(&node[A].hs); /* From here on, only the attacker sends as node A */
    replay(HS_MSG_HELLO);
    run(50000);
    /* Node B answers with a new nonce and a new ciphertext, so the key will be a new one. */
    CHECK(memcmp(&recorded[HS_MSG_CT_A].data[1], &old_ct_a[1], MLKEM_CT_BYTES) != 0);
    CHECK(memcmp(&recorded[HS_MSG_CT_A].data[1U + MLKEM_CT_BYTES], &old_ct_a[1U + MLKEM_CT_BYTES],
                 HS_NONCE_B_BYTES) != 0);
    CHECK(memcmp(&recorded[HS_MSG_CT_A].data[1121], &old_ct_a[1121], X25519_BYTES) != 0); /* X_B */
    replay(HS_MSG_CT_B);
    run(50000);
    CHECK(node[B].hs.expected == HS_MSG_CONFIRM_A);
    CHECK(memcmp(node[B].hs.pending.key, key, sizeof key) != 0);
    replay(HS_MSG_CONFIRM_A);
    run(50000);
    CHECK(node[B].last.result == HS_BAD_CONFIRM && node[B].hs.session_count == sessions);
    check_wiped(B);
    /* The running session was not disturbed. */
    CHECK(memcmp(hs_session(&node[B].hs)->key, key, sizeof key) == 0);

    /* A HELLO alone: node B forgets its shared secret after a second. */
    replay(HS_MSG_HELLO);
    run(50000);
    CHECK(!all_zero(node[B].hs.ss_1, MLKEM_SS_BYTES) && !all_zero(node[B].hs.ss_e, X25519_BYTES));
    run(1000000);
    CHECK(node[B].last.result == HS_TIMEOUT);
    check_wiped(B);

    /* Without CONFIRM_A it ends after a second; on a node without a session there is still none. */
    power_up(B);
    replay(HS_MSG_HELLO);
    run(50000);
    replay(HS_MSG_CT_B);
    run(1100000);
    CHECK(node[B].last.result == HS_TIMEOUT && hs_session(&node[B].hs) == NULL);
    check_wiped(B);
}

/* Messages that are not the next one are ignored. */
static void test_unexpected_messages(void)
{
    init();
    recording = true;
    CHECK(hs_start(&node[A].hs, now));
    run(100000);
    expect_confirmed(1);
    recording = false;
    hs_stop(&node[A].hs);
    power_up(B);
    for (uint8_t type = HS_MSG_CT_A; type <= HS_MSG_CONFIRM_B; type++) {
        replay(type);
        run(50000);
        CHECK(node[B].reports == 0U && node[B].hs.phase == HS_WAITING);
    }
    /* Wrong lengths. 33 is the HELLO of protocol v1: no answer, so there is no way back to v1. */
    static const size_t lengths[] = {33, 48, 50};
    for (size_t i = 0; i < 3U; i++) {
        recorded[HS_MSG_HELLO].len = lengths[i];
        replay(HS_MSG_HELLO);
        run(50000);
        CHECK(node[B].reports == 0U && node[B].hs.phase == HS_WAITING);
    }
}

/* Node A restarts in the middle: node B follows the new HELLO. */
static void test_interrupted(void)
{
    for (uint32_t after = 1000; after < 20000U; after += 1000U) {
        init();
        CHECK(hs_start(&node[A].hs, now));
        run(after);
        CHECK(hs_start(&node[A].hs, now));
        run(100000);
        CHECK(same_session());
        CHECK(node[B].last.result == HS_OK);
        check_wiped(A);
        check_wiped(B);
    }
}

/* A rekey that fails at any message leaves node A its old session, and node B as well, except that
 * node B has already changed over when only CONFIRM_B is lost. */
static void test_failed_rekey(void)
{
    uint32_t old_key[8];

    for (uint8_t message = HS_MSG_HELLO; message <= HS_MSG_CONFIRM_B; message++) {
        init();
        CHECK(hs_start(&node[A].hs, now));
        run(100000);
        expect_confirmed(1);
        memcpy(old_key, hs_session(&node[A].hs)->key, sizeof old_key);
        fault.from = message == HS_MSG_CT_A || message == HS_MSG_CONFIRM_B ? B : A;
        fault.message = message;
        fault.frame = 0;
        fault.lose = true;
        fault.times = 2;
        CHECK(hs_start(&node[A].hs, now));
        run(1900000);
        CHECK(fault.times == 0U && node[A].last.result == HS_TIMEOUT);
        CHECK(memcmp(hs_session(&node[A].hs)->key, old_key, sizeof old_key) == 0);
        CHECK(same_session() == (message != HS_MSG_CONFIRM_B));
        run(200000);
        expect_confirmed(3);
        CHECK(memcmp(hs_session(&node[A].hs)->key, old_key, sizeof old_key) != 0);
    }
}

/* Node B restarts alone: its REQUEST makes node A start a handshake. */
static void test_request(void)
{
    init();
    CHECK(hs_start(&node[A].hs, now));
    run(100000);
    expect_confirmed(1);
    run(20000000);
    CHECK(node[A].reports == 1U);
    power_up(B);
    run(100000);
    CHECK(same_session() && node[A].last.session == 2U && node[B].last.session == 1U);

    /* Again soon after: within the gap, then answered. */
    power_up(B);
    run(1500000);
    CHECK(hs_session(&node[B].hs) == NULL && node[A].last.session == 2U);
    run(1000000);
    CHECK(same_session() && node[A].last.session == 3U);

    /* Node B asks once per second, also when nobody answers. */
    init();
    node[A].off = true;
    run(5500000);
    CHECK(node[B].tp.stats.frames_sent == 6U && node[B].reports == 0U);

    /* A node A without keys does not answer. */
    node[A].off = false;
    run(3000000);
    CHECK(node[A].reports == 0U && node[B].tp.stats.frames_sent == 9U);
}

/* An attacker sends REQUEST for two minutes: few rekeys, and never a moment without a session. */
static void forge_requests(uint32_t period_us, uint32_t seconds, uint32_t least_gap_us)
{
    static const can_frame_t request = {.id = 0x701, .len = 8, .data = {0x01, HS_MSG_REQUEST}};
    uint32_t last = 0;
    uint32_t sessions = node[A].hs.session_count;
    uint32_t next = now;

    for (uint32_t t = 0; t < seconds * 100U; t++) {
        uint32_t before = node[A].hs.started;

        if ((int32_t)(now - next) >= 0) {
            next += period_us;
            (void)isotp_handle_frame(&node[A].tp, &request, now);
        }
        run(10000);
        CHECK(hs_session(&node[A].hs) != NULL && hs_session(&node[B].hs) != NULL);
        if (node[A].hs.started != before) {
            CHECK(last == 0U || node[A].hs.started - last >= least_gap_us);
            last = node[A].hs.started;
        }
    }
    run(200000);
    CHECK(same_session());
    CHECK(node[A].hs.session_count > sessions);
}

static void test_forged_requests(void)
{
    uint32_t sessions;

    init();
    CHECK(hs_start(&node[A].hs, now));
    run(100000);
    /* Every 500 ms: answered at 0, 2, 6, 14, 30, 62, 94 s. */
    forge_requests(500000, 100, HS_REQUEST_GAP_US);
    CHECK(node[A].hs.session_count == 1U + 7U);
    CHECK(node[A].hs.request_gap == HS_REQUEST_MAX_US);
    run(11000000); /* Quiet: starts anew */
    sessions = node[A].hs.session_count;
    forge_requests(100000, 1, HS_REQUEST_GAP_US);
    CHECK(node[A].hs.session_count == sessions + 1U);
    CHECK(node[A].hs.request_gap == HS_REQUEST_GAP_US);

    /* Node B ignores a REQUEST, node A one of the wrong length. */
    run(11000000);
    sessions = node[A].hs.session_count;
    static const uint8_t request[2] = {HS_MSG_REQUEST, 0};
    uint32_t reports = node[B].reports;
    CHECK(isotp_send(&node[A].tp, request, 1, now));
    CHECK(isotp_send(&node[B].tp, request, 2, now));
    run(200000);
    CHECK(node[B].reports == reports && node[B].hs.phase == HS_DONE);
    CHECK(node[A].hs.session_count == sessions);

    /* After a handshake that came to nothing, node B still has its session and does not ask. */
    static const uint8_t hello[HS_HELLO_LEN] = {HS_MSG_HELLO};
    CHECK(isotp_send(&node[A].tp, hello, sizeof hello, now));
    run(1500000);
    CHECK(node[B].hs.phase == HS_WAITING && hs_session(&node[B].hs) != NULL);
    uint32_t frames = node[B].tp.stats.frames_sent;
    run(5000000);
    CHECK(node[B].tp.stats.frames_sent == frames && node[A].hs.session_count == sessions);
}

/* One node starts late, or restarts. */
static void test_power_up(void)
{
    init();
    node[B].off = true;
    CHECK(hs_start(&node[A].hs, now));
    run(2500000);
    CHECK(node[A].results[0] == HS_TIMEOUT && node[A].results[1] == HS_TIMEOUT);
    power_up(B);
    run(700000);
    expect_confirmed(4);

    /* Node A restarts: a new handshake replaces node B's session. */
    power_up(A);
    CHECK(hs_start(&node[A].hs, now));
    run(100000);
    CHECK(same_session() && node[B].last.session == 2U && node[A].last.session == 1U);
}

/* Each of the six uses of the TRNG fails once: clean end, then the next attempt succeeds. */
static void test_trng_failure(void)
{
    static const struct {
        hs_result_t a;
        hs_result_t b;
    } expected[] = {
        {HS_ERR_TRNG, HS_OK},     /* nonce_A: node B hears of the second attempt only */
        {HS_ERR_TRNG, HS_OK},      /* x_A */
        {HS_TIMEOUT, HS_ERR_TRNG}, /* nonce_B */
        {HS_TIMEOUT, HS_ERR_TRNG}, /* x_B */
        {HS_TIMEOUT, HS_ERR_TRNG}, /* ML-KEM on node B */
        {HS_ERR_TRNG, HS_INTERRUPTED}, /* ML-KEM on node A: node B waits until the next HELLO */
    };

    for (unsigned call = 1; call <= 6U; call++) {
        init();
        idle_time = false; /* Every key pair is made when it is needed */
        test_only_rng_fail_once(call);
        CHECK(hs_start(&node[A].hs, now));
        run(500000);
        CHECK(hs_session(&node[A].hs) == NULL && hs_session(&node[B].hs) == NULL);
        if (call <= 2U || call == 6U) {
            check_wiped(A);
        } else {
            check_wiped(B);
        }
        run(700000);
        expect_confirmed(2);
        CHECK(node[A].results[0] == expected[call - 1U].a);
        CHECK(node[B].results[0] == expected[call - 1U].b);
    }

    /* A generator that stays broken: an attempt every second, never a session. */
    init();
    test_only_rng_set_failure(true);
    CHECK(hs_start(&node[A].hs, now));
    run(5500000);
    CHECK(!node[A].hs.x_next_ready && all_zero(node[A].hs.x_next, X25519_BYTES));
    CHECK(node[A].reports == 6U && node[A].last.result == HS_ERR_TRNG && node[B].reports == 0U);
    CHECK(node[A].last.frames == 0U && hs_session(&node[A].hs) == NULL);
    test_only_rng_set_failure(false);
    run(700000);
    expect_confirmed(7);
}

/* Every byte of the transcript (HELLO, CT_A, CT_B), changed on its way: the confirmation fails and
 * neither node gets a session. */
static void test_transcript(void)
{
    static const struct {
        int from;
        uint8_t message;
        uint32_t len;
    } messages[] = {{A, HS_MSG_HELLO, HS_HELLO_LEN}, {B, HS_MSG_CT_A, HS_CT_A_LEN},
                    {A, HS_MSG_CT_B, HS_CT_B_LEN}};

    for (size_t m = 0; m < 3U; m++) {
        for (uint32_t i = 1; i < messages[m].len; i++) { /* Another type byte is another message */
            bool single = messages[m].len <= 62U;

            init();
            fault.from = messages[m].from;
            fault.message = messages[m].message;
            fault.frame = single || i < 62U ? 0U : 1U + (i - 62U) / 63U;
            fault.byte = single || i < 62U ? 2U + i : 1U + (i - 62U) % 63U;
            fault.lose = false;
            fault.times = 1;
            CHECK(hs_start(&node[A].hs, now));
            run(100000);
            CHECK(fault.times == 0U);
            CHECK(node[B].reports == 1U && node[B].results[0] == HS_BAD_CONFIRM);
            CHECK(hs_session(&node[A].hs) == NULL && hs_session(&node[B].hs) == NULL);
            check_wiped(B);
        }
    }
}

/* Points of low order instead of X_A, X_B or a static key: the attempt ends, nothing is left, and an
 * honest handshake works again afterwards. The points: 0, 1, and p - 1. */
static void test_zero_secret(void)
{
    static uint8_t low[3][X25519_BYTES] = {{0}, {1}, {0}};
    static uint8_t message[HS_CT_A_LEN];

    memset(low[2], 0xFF, X25519_BYTES);
    low[2][0] = 0xECU;
    low[2][31] = 0x7FU;
    for (size_t i = 0; i < 3U; i++) {
        /* X_A, sent by an attacker */
        init();
        message[0] = HS_MSG_HELLO;
        memcpy(&message[1U + HS_NONCE_A_BYTES], low[i], X25519_BYTES);
        CHECK(isotp_send(&node[A].tp, message, HS_HELLO_LEN, now));
        run(50000);
        CHECK(node[B].reports == 1U && node[B].results[0] == HS_ZERO_SECRET);
        CHECK(node[B].tp.stats.frames_sent == 1U); /* Its REQUEST; no answer to the HELLO */
        check_wiped(B);
        CHECK(hs_start(&node[A].hs, now));
        run(100000);
        CHECK(same_session());

        /* X_B, from an attacker in place of node B */
        init();
        hs_stop(&node[B].hs);
        CHECK(hs_start(&node[A].hs, now));
        run(5000);
        message[0] = HS_MSG_CT_A;
        memcpy(&message[HS_CT_A_LEN - X25519_BYTES], low[i], X25519_BYTES);
        CHECK(isotp_send(&node[B].tp, message, HS_CT_A_LEN, now));
        run(30000);
        CHECK(node[A].reports == 1U && node[A].results[0] == HS_ZERO_SECRET);
        check_wiped(A);

        /* A static key like that in the key page */
        init();
        use_x25519_keys(A, x_secret[A], low[i]);
        CHECK(hs_start(&node[A].hs, now));
        run(100000);
        CHECK(node[A].results[0] == HS_ZERO_SECRET && hs_session(&node[A].hs) == NULL);
        check_wiped(A);
        init();
        use_x25519_keys(B, x_secret[B], low[i]);
        CHECK(hs_start(&node[A].hs, now));
        run(100000);
        CHECK(node[B].results[0] == HS_ZERO_SECRET && hs_session(&node[B].hs) == NULL);
        check_wiped(B);
    }
    CHECK(strcmp(hs_result_name(HS_ZERO_SECRET), "ZERO_SECRET") == 0);
}

static void test_hardware_faults(void)
{
    /* The first hash is node A's: nothing leaves afterwards. */
    init();
    test_only_hash_fails = true;
    CHECK(hs_start(&node[A].hs, now));
    run(100000);
    CHECK(node[A].last.result == HS_ERR_CRYPTO);
    check_wiped(A);
    test_only_hash_fails = false;
    run(1200000);
    expect_confirmed(2);

    /* The AES block fails after n blocks: never a session on one side with a different key. */
    for (uint32_t n = 0; n < 14U; n++) {
        init();
        test_only_aes_blocks_until_fault = n;
        CHECK(hs_start(&node[A].hs, now));
        run(500000);
        CHECK(hs_session(&node[A].hs) == NULL);
        test_only_aes_blocks_until_fault = UINT32_MAX;
        run(700000);
        CHECK(same_session());
        check_wiped(A);
        check_wiped(B);
    }

    /* A damaged own key is recognised. */
    init();
    dk[A][MLKEM_DK_BYTES - 40U] ^= 1U; /* Stored hash of the public key */
    CHECK(hs_start(&node[A].hs, now));
    run(100000);
    CHECK(node[A].last.result == HS_ERR_KEY);
    check_wiped(A);
    dk[A][MLKEM_DK_BYTES - 40U] ^= 1U;
}

int main(void)
{
    test_only_rng_reset();
    CHECK(mlkem768_native_keypair(ek[A], dk[A]) == 0);
    CHECK(mlkem768_native_keypair(ek[B], dk[B]) == 0);
    CHECK(mlkem768_native_keypair(other_ek, other_dk) == 0);
    for (size_t i = 0; i < 3U; i++) {
        CHECK(x25519_keypair(x_secret[i], x_public[i]));
    }
    test_normal();
    test_specification();
    test_wrong_static_key();
    test_changed_messages();
    test_transcript();
    test_zero_secret();
    test_lost_messages();
    test_switching();
    test_early_wipe();
    test_prepared();
    test_replay();
    test_unexpected_messages();
    test_interrupted();
    test_failed_rekey();
    test_request();
    test_forged_requests();
    test_power_up();
    test_trng_failure();
    test_hardware_faults();
    return 0;
}
