/* Key rotation: both nodes over a simulated bus, with real ML-KEM, X25519, LMS check and CMAC, and with flash
 * that can lose power at any write. The loop does what firmware/app/main.c does. */
#include <string.h>

#include "anchor.h"
#include "check.h"
#include "handshake.h"
#include "nvm_port.h"
#include "rotate.h"
#include "sha256_sw.h"
#include "test_only_aes.h"
#include "test_only_lms_sign.h"
#include "test_only_rng.h"
#include "test_only_sha256.h"

#define STEP_US  50U
#define FRAME_US 350U
#define PAGE     8192U

enum { A, B };

typedef struct {
    _Alignas(16) uint8_t slots[4][PAGE];
    uint32_t operations; /* Writes and erases so far */
    uint32_t cut_at;     /* At this one the power fails half-way; 0: never */
    uint32_t fail_at;    /* This one reports an error; 0: never */
    bool cut;            /* The power is off: nothing works until the restart */
    bool damaged;        /* Slot parts that cannot be read */
    const uint8_t *damaged_at;
} flash_t;

typedef struct {
    hs_t hs;
    isotp_t tp;
    rot_t rot;
    can_frame_t queued;
    bool pending;
    uint32_t session_number;
    uint32_t sessions;
    uint32_t frames;       /* Of the latest handshake */
    rot_event_t last;      /* Latest event but CERT */
    rot_code_t verdict;    /* Of the latest CERT event */
    uint32_t certs;
    uint32_t settled;
    uint32_t failed;
} node_t;

static flash_t flash[2];
static node_t node[2];
static int current; /* Whose flash the port functions mean */
static _Alignas(16) uint8_t anchor_page[PAGE];
static uint32_t now = UINT32_MAX - 200000U; /* The clock wraps during the first test */
static int sending = -1;
static uint32_t bus_free_at;

/* Loses, or changes a byte of, the given message type (0: none) this many times. */
static struct {
    uint8_t type;
    uint32_t times;
    bool change;
    bool changing;
} fault;
static uint8_t current_type[2];
static uint32_t seen[16]; /* Messages of each type on the bus */

/* The PC */
static bool pc_works = true;
static uint8_t pc_keys[ROT_PUBLIC_BYTES];
static uint8_t pc_cert[ROT_CERT_BYTES];

/* --- Flash --- */

const void *nvm_port_slot(uint32_t slot)
{ return flash[current].slots[slot]; }
const void *nvm_port_anchor(void) { return anchor_page; }
bool nvm_port_damaged(const void *area, size_t len)
{
    CHECK(len > 0U);
    return flash[current].damaged && flash[current].damaged_at == area;
}

/* Counts the operation. False: it does not (fully) happen. */
static bool operate(flash_t *f, bool *half)
{
    *half = false;
    if (f->cut) {
        return false;
    }
    f->operations++;
    if (f->operations == f->cut_at) {
        f->cut = true;
        *half = true;
        return false;
    }
    return f->operations != f->fail_at;
}

bool nvm_port_erase(uint32_t slot)
{
    flash_t *f = &flash[current];
    bool half;
    bool ok = operate(f, &half);

    if (ok) {
        memset(f->slots[slot], 0xFF, PAGE);
        if (f->damaged_at == f->slots[slot]) {
            f->damaged = false;
        }
    } else if (half) {
        /* Some bits are erased, others not yet */
        for (size_t i = 0; i < PAGE; i += 3U) {
            f->slots[slot][i] |= 0x5AU;
        }
    }
    return ok;
}

bool nvm_port_write(uint32_t slot, uint32_t offset, const void *data, size_t len)
{
    flash_t *f = &flash[current];
    bool half;
    bool ok = operate(f, &half);

    if (ok || half) {
        for (size_t i = 0; i < len; i++) {
            CHECK(f->slots[slot][offset + i] == 0xFFU);
        }
        memcpy(&f->slots[slot][offset], data, half ? len / 2U : len);
        if (half) { /* The 16 bytes being written cannot be read afterwards */
            f->damaged = true;
            f->damaged_at = f->slots[slot];
        }
    }
    return ok;
}

/* --- Nodes and bus --- */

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

static void sign(uint8_t *cert)
{
    uint8_t msg[20 + 5 + ROT_PUBLIC_BYTES];
    memcpy(msg, "SecureCAN-PQ cert v1", 20);
    memcpy(msg + 20, cert, sizeof msg - 20);
    test_only_lms_sign(cert + 5 + ROT_PUBLIC_BYTES, msg, sizeof msg);
}

static void fill_cert(char target, uint32_t version, const uint8_t *keys)
{
    pc_cert[0] = (uint8_t)target;
    for (uint32_t i = 0; i < 4U; i++) {
        pc_cert[1U + i] = (uint8_t)(version >> (8U * i));
    }
    memcpy(&pc_cert[5], keys, ROT_PUBLIC_BYTES);
    sign(pc_cert);
}

/* Over the serial port of node A. */
static void deliver(void)
{
    char text[200];
    uint8_t hash[32];
    int n;

    CHECK(rot_cert_command(&node[A].rot, "BEGIN", now).ok);
    for (uint32_t i = 0; i < ROT_CERT_BYTES; i += 64U) {
        n = sprintf(text, "DATA %u ", i);
        for (uint32_t k = i; k < i + 64U && k < ROT_CERT_BYTES; k++) {
            n += sprintf(text + n, "%02x", pc_cert[k]);
        }
        CHECK(rot_cert_command(&node[A].rot, text, now).ok);
    }
    (void)sha256_sw(&(kdf_part_t){pc_cert, sizeof pc_cert}, 1, hash);
    n = sprintf(text, "COMMIT ");
    for (uint32_t i = 0; i < 32U; i++) {
        n += sprintf(text + n, "%02x", hash[i]);
    }
    CHECK(rot_cert_command(&node[A].rot, text, now).ok);
}

static void note(int n, const rot_event_t *e)
{
    if (strcmp(e->state, "CERT") == 0) {
        node[n].certs++;
        node[n].verdict = e->code;
        return;
    }
    node[n].last = *e;
    node[n].settled += strcmp(e->state, "SETTLED") == 0 ? 1U : 0U;
    node[n].failed += strcmp(e->state, "FAILED") == 0 ? 1U : 0U;
}
static void event_a(const rot_event_t *e) { note(A, e); }
static void event_b(const rot_event_t *e) { note(B, e); }

static void power_up(int n)
{
    const isotp_config_t bus[2] = {{send_a, idle_a, 0x700, 0x701, 0, 0}, {send_b, idle_b, 0x701, 0x700, 0, 0}};
    const rot_config_t rot = {n == A ? 'A' : 'B', &node[n].hs,           &node[n].tp, sha256_sw, cycles,
                              n == A ? event_a : event_b};

    memset(&node[n], 0, sizeof node[n]);
    flash[n].cut = false;
    flash[n].cut_at = 0;
    current = n;
    isotp_init(&node[n].tp, &bus[n]);
    hs_init(&node[n].hs, &(hs_config_t){.initiator = n == A, .tp = &node[n].tp, .cycles = cycles});
    rot_init(&node[n].rot, &rot);
    CHECK(rot_load(&node[n].rot, now) == NVM_OK); /* Always a valid key set */
    (void)hs_start(&node[n].hs, now);
}

static bool disturbed(int from, can_frame_t *frame)
{
    uint8_t type = frame->data[0] >> 4;

    if (type == 3U) {
        return false;
    }
    if (type != 2U) {
        current_type[from] = type == 0U && frame->data[0] != 0U ? frame->data[1] : frame->data[2];
        seen[current_type[from] & 15U]++;
        fault.changing = fault.times > 0U && current_type[from] == fault.type;
        if (fault.changing) {
            fault.times--;
            if (fault.change) {
                frame->data[40] ^= 1U;
                return false;
            }
            return true;
        }
    }
    return false;
}

static void pass(int n)
{
    node_t *x = &node[n];
    hs_report_t report;
    const uint8_t *msg;
    size_t len;

    current = n;
    msg = isotp_received(&x->tp, &len);
    if (msg != NULL && rot_receive(&x->rot, msg, len, now)) {
        isotp_release(&x->tp, now);
    }
    hs_poll(&x->hs, now);
    if (hs_session_number(&x->hs) != x->session_number) {
        x->session_number = hs_session_number(&x->hs);
        x->sessions++;
        rot_session_changed(&x->rot, now);
    }
    if (hs_take_report(&x->hs, &report)) {
        x->frames = report.frames;
        rot_handshake_result(&x->rot, report.result, now);
    }
    rot_poll(&x->rot, now);
    isotp_poll(&x->tp, now);
    (void)hs_idle_work(&x->hs);
    if (n == A && pc_works) {
        const uint8_t *data;
        uint32_t offset;
        uint32_t size;

        while (rot_take_public(&x->rot, 64U, &offset, &data, &size)) {
            memcpy(pc_keys + offset, data, size);
            if (offset + size == ROT_PUBLIC_BYTES) {
                fill_cert(x->rot.target, x->rot.version, pc_keys);
                deliver();
            }
        }
    }
    if (flash[n].cut) {
        power_up(n);
    }
}

static void run(uint32_t us)
{
    for (uint32_t t = 0; t < us; t += STEP_US) {
        now += STEP_US;
        if (sending >= 0 && now == bus_free_at) {
            can_frame_t frame = node[sending].queued;
            int from = sending;

            sending = -1;
            node[from].pending = false;
            if (!disturbed(from, &frame)) {
                (void)isotp_handle_frame(&node[1 - from].tp, &frame, now);
            }
        }
        for (int n = A; n <= B; n++) {
            pass(n);
            if (sending < 0 && node[n].pending) {
                sending = n;
                bus_free_at = now + FRAME_US;
            }
        }
    }
}

static bool same_session(void)
{
    const cmac_hw_t *a = hs_session(&node[A].hs);
    const cmac_hw_t *b = hs_session(&node[B].hs);
    return a != NULL && b != NULL && memcmp(a->key, b->key, sizeof a->key) == 0;
}

static bool contains(const void *where, size_t size, const uint8_t secret[32])
{
    for (size_t i = 0; i + 32U <= size; i++) {
        if (memcmp((const uint8_t *)where + i, secret, 32) == 0) {
            return true;
        }
    }
    return false;
}

/* Both nodes: one set in flash, the same versions, keys that belong together, nothing left over. */
static void expect_settled(uint32_t va, uint32_t vb)
{
    static const nvm_record_t zero;
    uint8_t ct[MLKEM_CT_BYTES];
    uint8_t ss[2][32];

    CHECK(same_session());
    for (int n = A; n <= B; n++) {
        const rot_t *r = &node[n].rot;

        current = n;
        CHECK(rot_set_count(r) == 1U && !rot_busy(r) && r->active == r->sets.best);
        CHECK(r->sets.best->versions[0] == va && r->sets.best->versions[1] == vb);
        CHECK(rot_check(r) == NVM_OK && nvm_check(n == A ? 'A' : 'B', r->sets.best) == NVM_OK);
        CHECK(memcmp(&r->pending, &zero, sizeof zero) == 0);
        CHECK(node[n].hs.config.own_dk == r->sets.best->keys.own_dk);
        CHECK(node[n].hs.static_result == HS_OK);
        CHECK(node[n].hs.next_own_x == NULL && memcmp(node[n].hs.next_ss_s, &zero, 32) == 0);
    }
    for (int n = A; n <= B; n++) {
        const nvm_keys_t *own = &node[n].rot.sets.best->keys;
        const nvm_keys_t *peer = &node[1 - n].rot.sets.best->keys;

        CHECK(mlkem_encaps(ct, ss[0], peer->peer_ek) == MLKEM_OK && mlkem_decaps(ss[1], ct, own->own_dk) == MLKEM_OK);
        CHECK(memcmp(ss[0], ss[1], 32) == 0);
        CHECK(x25519_shared(ss[0], own->own_x, own->peer_x) && memcmp(ss[0], node[n].hs.ss_s, 32) == 0);
    }
    CHECK(memcmp(node[A].hs.ss_s, node[B].hs.ss_s, 32) == 0);
}

/* New keys in both flashes, versions 1 and 1, and a session. */
static void init(void)
{
    static uint8_t ek[2][MLKEM_EK_BYTES], dk[2][MLKEM_DK_BYTES], xs[2][32], xp[2][32];
    static nvm_record_t record;

    memset(&fault, 0, sizeof fault);
    memset(seen, 0, sizeof seen);
    pc_works = true;
    sending = -1;
    for (int n = A; n <= B; n++) {
        CHECK(mlkem_keypair(ek[n], dk[n]) == MLKEM_OK && x25519_keypair(xs[n], xp[n]));
    }
    for (int n = A; n <= B; n++) {
        nvm_writer_t w;
        const nvm_record_t *stored;

        memset(&flash[n], 0, sizeof flash[n]);
        memset(flash[n].slots, 0xFF, sizeof flash[n].slots);
        current = n;
        memcpy(record.keys.own_dk, dk[n], sizeof dk[n]);
        memcpy(record.keys.peer_ek, ek[1 - n], sizeof ek[n]);
        memcpy(record.keys.own_x, xs[n], 32);
        memcpy(record.keys.peer_x, xp[1 - n], 32);
        record.versions[0] = 1;
        record.versions[1] = 1;
        nvm_write_begin(&w, n == A ? 'A' : 'B', &record, NULL);
        while (nvm_write_step(&w, &stored) == NVM_BUSY) {
        }
        CHECK(stored != NULL);
    }
    power_up(A);
    power_up(B);
    run(100000);
    expect_settled(1, 1);
    flash[A].operations = 0;
    flash[B].operations = 0;
}

static rot_code_t rotate(char target, uint32_t version)
{
    current = A;
    return rot_start(&node[A].rot, target, version, now);
}

static void expect_failed(rot_code_t a, uint32_t us)
{
    run(us);
    CHECK(node[A].failed == 1U && node[A].last.code == a);
    CHECK(node[A].settled == 0U && node[B].settled == 0U);
    expect_settled(1, 1);
    CHECK(flash[A].operations == 0U && flash[B].operations == 0U); /* The flash was not touched */
}

/* --- Tests --- */

static void test_normal(void)
{
    uint8_t old_x[32];
    uint8_t old_dk[32];
    uint8_t old_ss_s[32];

    for (int target = A; target <= B; target++) {
        init();
        memcpy(old_x, node[target].rot.sets.best->keys.own_x, 32);
        memcpy(old_ss_s, node[target].hs.ss_s, 32);
        memcpy(old_dk, node[target].rot.sets.best->keys.own_dk, 32);
        CHECK(contains(flash[target].slots, sizeof flash[target].slots, old_x));
        CHECK(rotate(target == A ? 'A' : 'B', 2) == ROT_OK && rot_busy(&node[A].rot));
        run(400000);
        expect_settled(target == A ? 2 : 1, target == B ? 2 : 1);
        for (int n = A; n <= B; n++) {
            CHECK(node[n].settled == 1U && node[n].failed == 0U && node[n].certs == 1U);
            CHECK(node[n].verdict == ROT_OK && rot_verdicts(&node[n].rot, ROT_OK) == 1U);
            CHECK(node[n].sessions == 2U);
            CHECK(!contains(flash[n].slots, sizeof flash[n].slots, old_x));
        }
        CHECK(node[A].frames == 43U && seen[HS_MSG_USE] == 1U); /* One more, for USE */
        /* The old private keys are nowhere any more: not in flash, not in RAM. */
        CHECK(!contains(&node[target], sizeof node[target], old_x));
        CHECK(!contains(&node[target], sizeof node[target], old_dk));
        CHECK(!contains(&node[A], sizeof node[A], old_ss_s) && !contains(&node[B], sizeof node[B], old_ss_s));
        CHECK(!contains(flash[target].slots, sizeof flash[target].slots, old_dk));
        /* A new pair, and the other node's keys unchanged. */
        CHECK(!contains(&node[1 - target], sizeof node[target], node[target].rot.sets.best->keys.own_x));

        /* Afterwards everything is as before: normal handshakes, quiet bus, and a further rotation. */
        memset(seen, 0, sizeof seen);
        CHECK(hs_start(&node[A].hs, now));
        run(100000);
        CHECK(node[A].frames == 42U && seen[HS_MSG_USE] == 0U && node[A].sessions == 3U);
        run(3000000);
        for (uint32_t i = HS_MSG_REQUEST; i < 16U; i++) {
            CHECK(seen[i] == 0U);
        }
        CHECK(rotate(target == A ? 'A' : 'B', 2) == ROT_OLD_VERSION);
        CHECK(rotate(target == A ? 'B' : 'A', 7) == ROT_OK);
        run(400000);
        expect_settled(target == A ? 2 : 7, target == B ? 2 : 7);
        power_up(target);
        run(1500000);
        expect_settled(target == A ? 2 : 7, target == B ? 2 : 7);
    }
}

static void test_start_refused(void)
{
    init();
    CHECK(rotate('C', 2) == ROT_WRONG_NODE && rotate('B', 1) == ROT_OLD_VERSION && rotate('B', 0) == ROT_OLD_VERSION);
    anchor_page[9] ^= 1U;
    CHECK(rotate('B', 2) == ROT_NO_ANCHOR);
    anchor_page[9] ^= 1U;
    CHECK(rotate('B', 2) == ROT_OK);
    CHECK(rotate('B', 3) == ROT_OK); /* Begins again */
    CHECK(node[A].failed == 1U && node[A].last.code == ROT_INTERRUPTED);
    run(400000);
    expect_settled(1, 3);
    hs_stop(&node[A].hs);
    CHECK(rotate('B', 4) == ROT_NO_SESSION);
}

static void expect_verdicts(rot_code_t code, uint32_t certs)
{
    run(200000);
    for (int n = A; n <= B; n++) {
        CHECK(node[n].certs == certs && node[n].verdict == code && rot_verdicts(&node[n].rot, code) >= 1U);
        CHECK(rot_verdicts(&node[n].rot, ROT_OK) == 0U);
        CHECK(node[n].sessions == 1U);
    }
    expect_settled(1, 1);
    CHECK(flash[A].operations == 0U && flash[B].operations == 0U);
}

/* Certificates that nobody asked for. */
static void test_attacks(void)
{
    uint8_t keys[ROT_PUBLIC_BYTES];

    init();
    memset(keys, 0x77, sizeof keys);
    fill_cert('B', 2, keys); /* Forged: every part of what is signed, and the signature, matter */
    pc_cert[900] ^= 1U;
    deliver();
    expect_verdicts(ROT_BAD_SIGNATURE, 1);
    fill_cert('B', 2, keys);
    pc_cert[1] = 3;
    deliver();
    expect_verdicts(ROT_BAD_SIGNATURE, 2);
    fill_cert('B', 2, keys);
    pc_cert[0] = 'A';
    deliver();
    expect_verdicts(ROT_BAD_SIGNATURE, 3);
    fill_cert('B', 2, keys);
    pc_cert[2000] ^= 0x80U;
    deliver();
    expect_verdicts(ROT_BAD_SIGNATURE, 4);
    CHECK(rot_verdicts(&node[B].rot, ROT_BAD_SIGNATURE) == 4U);
    fill_cert('B', 1, keys); /* Genuine, but old */
    deliver();
    expect_verdicts(ROT_OLD_VERSION, 5);
    fill_cert('C', 9, keys);
    deliver();
    expect_verdicts(ROT_WRONG_NODE, 6);
    fill_cert('B', 2, keys); /* Genuine and new, but there is no rotation */
    deliver();
    expect_verdicts(ROT_NO_ROTATION, 7);
    anchor_page[70] ^= 1U;
    deliver();
    expect_verdicts(ROT_NO_ANCHOR, 8);
    anchor_page[70] ^= 1U;

    /* Truncated, or too long: only straight from the bus. */
    static uint8_t raw[1U + ROT_CERT_BYTES];
    static const size_t lengths[] = {1, 2, 6, 1222, 1U + ROT_CERT_BYTES - 1U};
    raw[0] = 10;
    for (uint32_t i = 0; i < 5U; i++) {
        memcpy(raw + 1, pc_cert, sizeof raw - 1U);
        CHECK(isotp_send(&node[A].tp, raw, lengths[i], now));
        run(100000);
        CHECK(node[B].certs == 9U + i && node[B].verdict == ROT_BAD_LENGTH);
        CHECK(rot_verdicts(&node[B].rot, ROT_BAD_LENGTH) == i + 1U);
    }
    rot_reset_counters(&node[B].rot);
    CHECK(rot_verdicts(&node[B].rot, ROT_BAD_LENGTH) == 0U);
    CHECK(rotate('B', 2) == ROT_OK);
    run(400000);
    expect_settled(1, 2);

    /* The certificate just used, again. */
    deliver();
    run(200000);
    CHECK(node[A].verdict == ROT_OLD_VERSION && node[B].verdict == ROT_OLD_VERSION);
    expect_settled(1, 2);
}

/* Wrong certificates while a rotation waits for one: it ends, and the new private keys are gone. */
static void test_attacks_during(void)
{
    static const rot_code_t expected[] = {ROT_BAD_SIGNATURE, ROT_OLD_VERSION, ROT_WRONG_NODE, ROT_WRONG_NODE,
                                          ROT_WRONG_KEYS,    ROT_NO_ROTATION, ROT_WRONG_KEYS};

    for (uint32_t i = 0; i < 7U; i++) {
        char target = i == 6U ? 'A' : 'B';

        init();
        pc_works = false;
        CHECK(rotate(target, 5) == ROT_OK);
        run(50000);
        CHECK(node[A].rot.phase == ROT_WAIT_CERT && node[B].rot.phase == ROT_WAIT_CERT);
        memcpy(pc_keys, node[A].rot.public_keys, sizeof pc_keys);
        if (i == 0U) {
            fill_cert('B', 5, pc_keys);
            pc_cert[ROT_CERT_BYTES - 1U] ^= 1U;
        } else if (i == 1U) {
            fill_cert('B', 1, pc_keys);
        } else if (i == 2U) {
            fill_cert('A', 5, pc_keys); /* Genuine, for the other node */
        } else if (i == 3U) {
            fill_cert('C', 5, pc_keys);
        } else if (i == 5U) {
            fill_cert('B', 6, pc_keys);
        } else {
            pc_keys[i == 4U ? 0U : ROT_PUBLIC_BYTES - 1U] ^= 1U;
            fill_cert(target, 5, pc_keys);
        }
        deliver();
        run(100000);
        CHECK(node[A].verdict == expected[i]);
        /* When node A's own keys change, node B cannot know them: node A alone refuses. Node B then waits
         * for a handshake that does not come. */
        CHECK(node[B].verdict == (i == 6U ? ROT_OK : expected[i]));
        run(i == 6U ? 6100000U : 100000U);
        CHECK(node[B].failed == 1U);
        expect_failed(expected[i], 100000);
    }
}

/* A message is lost or changed on the bus. */
static void test_lost(void)
{
    static const struct {
        uint8_t type;
        uint32_t times;
        bool change;
        bool succeeds;
        rot_code_t why;
    } cases[] = {
        {8, 1, false, false, ROT_TIMEOUT},  /* ROTATE */
        {9, 1, false, false, ROT_TIMEOUT},  /* KEYS */
        {9, 1, true, false, ROT_TIMEOUT},   /* Changed: node A must not pass such keys to the PC */
        {10, 1, false, false, ROT_TIMEOUT}, /* CERT */
        {10, 1, true, false, ROT_BAD_SIGNATURE},
        {11, 1, false, false, ROT_TIMEOUT}, /* RESULT */
        {7, 1, false, true, ROT_OK},        /* USE: node B takes the old keys, the next try confirms */
        {7, 99, false, false, ROT_NOT_CONFIRMED},
        {1, 1, false, true, ROT_OK},
        {4, 2, false, true, ROT_OK},
        {4, 3, false, false, ROT_NOT_CONFIRMED},
        {5, 1, false, true, ROT_OK}, /* CONFIRM_B: node B has changed over already */
        {12, 1, false, true, ROT_OK},
        {12, 9, false, true, ROT_OK}, /* SETTLED */
    };

    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        init();
        CHECK(rotate('B', 2) == ROT_OK);
        fault.type = cases[i].type;
        fault.times = cases[i].times;
        fault.change = cases[i].change;
        run(6500000);
        fault.times = 0;
        if (cases[i].succeeds) {
            CHECK(node[A].settled == 1U && node[B].settled == 1U && node[A].failed == 0U);
            expect_settled(1, 2);
        } else {
            /* Node B may wait up to 30 s for a certificate. */
            CHECK(node[A].failed == 1U && node[A].last.code == cases[i].why);
            run(30000000);
            expect_failed(cases[i].why, 100000);
        }
        CHECK(rotate('B', 9) == ROT_OK);
        run(400000);
        expect_settled(1, 9);
    }

    /* CONFIRM_B is lost until node A gives up: node B has stored the new set, node A has not. They must come
     * back together with the old one. */
    init();
    CHECK(rotate('B', 2) == ROT_OK);
    fault.type = HS_MSG_CONFIRM_B;
    fault.times = 3;
    fault.change = false;
    run(12000000);
    CHECK(node[A].failed == 1U && node[A].last.code != ROT_OK);
    expect_settled(1, 1);
}

/* The PC does not answer; or a normal handshake comes in between. */
static void test_abandoned(void)
{
    init();
    pc_works = false;
    CHECK(rotate('B', 2) == ROT_OK);
    expect_failed(ROT_TIMEOUT, 30500000);
    init();
    pc_works = false;
    CHECK(rotate('B', 2) == ROT_OK);
    run(50000);
    CHECK(hs_start(&node[A].hs, now));
    run(100000);
    CHECK(node[B].failed == 1U && node[B].last.code == ROT_INTERRUPTED);
    expect_failed(ROT_INTERRUPTED, 100000);
    pc_works = true;
    CHECK(rotate('B', 2) == ROT_OK);
    run(400000);
    expect_settled(1, 2);
}

/* The power of one node fails at each write or erase of a rotation. Both must end up with one common set. */
static void test_power_loss(void)
{
    uint32_t came_back_old = 0;
    uint32_t came_back_new = 0;

    for (char target = 'A'; target <= 'B'; target++) {
        for (int victim = A; victim <= B; victim++) {
            uint32_t at;

            for (at = 1; at < 50U; at++) {
                init();
                flash[victim].cut_at = at;
                CHECK(rotate(target, 2) == ROT_OK);
                run(400000);
                if (flash[victim].cut_at != 0U) {
                    break; /* The rotation has fewer operations */
                }
                run(9600000);
                bool is_new = node[A].rot.sets.best->versions[target == 'A' ? 0 : 1] == 2U;
                came_back_new += is_new ? 1U : 0U;
                came_back_old += is_new ? 0U : 1U;
                expect_settled(target == 'A' && is_new ? 2 : 1, target == 'B' && is_new ? 2 : 1);
                CHECK(rotate(target, 3) == ROT_OK); /* And it still works */
                run(400000);
                expect_settled(target == 'A' ? 3 : 1, target == 'B' ? 3 : 1);
            }
            CHECK(at == 8U); /* Erase, 4 writes, mark, erase the old slot */
        }
    }
    CHECK(came_back_old > 0U && came_back_new > 0U);

    /* Both at the same time, at any two points. */
    for (uint32_t a = 1; a <= 7U; a += 2U) {
        for (uint32_t b = 1; b <= 7U; b += 3U) {
            init();
            flash[A].cut_at = a;
            flash[B].cut_at = b;
            CHECK(rotate('B', 2) == ROT_OK);
            run(12000000);
            uint32_t vb = node[A].rot.sets.best->versions[1];
            expect_settled(1, vb);
            CHECK(vb == 1U || vb == 2U);
        }
    }
}

/* Restarts at other moments, all along the rotation. */
static void test_restart(void)
{
    for (uint32_t at = 1000; at < 120000U; at += 7300U) {
        for (int victim = A; victim <= B; victim++) {
            init();
            CHECK(rotate(victim == A ? 'A' : 'B', 2) == ROT_OK);
            run(at);
            power_up(victim);
            run(10000000);
            uint32_t v = node[A].rot.sets.best->versions[victim];
            CHECK(v == 1U || v == 2U);
            expect_settled(victim == A ? v : 1U, victim == B ? v : 1U);
        }
    }
}

/* The flash of a node refuses to work, once. */
static void test_flash_fault(void)
{
    for (int victim = A; victim <= B; victim++) {
        for (uint32_t at = 1; at <= 6U; at++) {
            init();
            flash[victim].fail_at = at;
            CHECK(rotate('B', 2) == ROT_OK);
            run(3000000);
            CHECK(node[victim].failed == 1U && node[victim].last.code == ROT_HARDWARE);
            CHECK(hs_start(&node[A].hs, now)); /* Node B's fault shows at the next handshake */
            run(6000000);
            expect_settled(1, 1);
        }
    }
}

static void run_until_commit(int n)
{
    for (uint32_t i = 0; node[n].rot.phase != ROT_COMMIT; i++) {
        CHECK(i < 10000U);
        run(STEP_US);
    }
}

/* Node B stores the new set, and somebody asks for the old one. */
static void test_use_during_commit(void)
{
    uint8_t use[HS_USE_LEN] = {HS_MSG_USE, 1, 0, 0, 0, 1, 0, 0, 0};

    init();
    CHECK(rotate('B', 2) == ROT_OK);
    run_until_commit(B);
    current = B;
    CHECK(rot_receive(&node[B].rot, use, sizeof use, now));
    run(400000);
    expect_settled(1, 2);
}

/* Both hold two sets, and node A has gone back to the old one, as it does while node B is away. USE brings them
 * together at once; changing sets on both sides could go on for ever. */
static void test_two_sets_each(void)
{
    init();
    CHECK(rotate('B', 2) == ROT_OK);
    fault.type = 12;
    fault.times = 99;
    run(400000);
    CHECK(rot_set_count(&node[A].rot) == 2U && rot_set_count(&node[B].rot) == 2U);
    power_up(A);
    power_up(B);
    fault.type = HS_MSG_HELLO;
    fault.times = 1;
    run(1300000);
    CHECK(same_session() && node[A].sessions == 1U);
    expect_settled(1, 1);
}

/* USE is not authenticated: forged ones may cost a handshake, nothing else. */
static void test_forged_use(void)
{
    uint8_t use[HS_USE_LEN] = {HS_MSG_USE, 9, 0, 0, 0, 9, 0, 0, 0};

    init();
    CHECK(isotp_send(&node[A].tp, use, sizeof use, now));
    run(100000);
    use[1] = 1;
    use[5] = 1;
    CHECK(isotp_send(&node[A].tp, use, sizeof use, now));
    run(100000);
    CHECK(node[A].sessions == 1U);
    CHECK(hs_start(&node[A].hs, now));
    run(100000);
    CHECK(node[A].sessions == 2U);
    expect_settled(1, 1);
}

int main(int argc, char **argv)
{
    anchor_t anchor = {.magic = 0x41514353U};

    test_only_aes_blocks_until_fault = UINT32_MAX;
    test_only_lms_key(anchor.key);
    (void)sha256_sw(&(kdf_part_t){&anchor, offsetof(anchor_t, checksum)}, 1, anchor.checksum);
    memset(anchor_page, 0xFF, sizeof anchor_page);
    memcpy(anchor_page, &anchor, sizeof anchor);

    /* In parts, so that they can run at the same time. */
    CHECK(argc == 2);
    if (strcmp(argv[1], "normal") == 0) {
        test_normal();
        test_start_refused();
        test_forged_use();
        test_use_during_commit();
        test_two_sets_each();
        test_abandoned();
    } else if (strcmp(argv[1], "attacks") == 0) {
        test_attacks();
        test_attacks_during();
    } else if (strcmp(argv[1], "lost") == 0) {
        test_lost();
    } else if (strcmp(argv[1], "power") == 0) {
        test_power_loss();
    } else if (strcmp(argv[1], "restart") == 0) {
        test_restart();
        test_flash_fault();
    } else {
        CHECK(!"unknown part");
    }
    return 0;
}
