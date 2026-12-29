#include "rotate.h"

#include <string.h>

#include "parse.h"
#include "secmem.h"

enum { /* Type byte; the handshake has 1 to 6 */
    MSG_USE = HS_MSG_USE,
    MSG_ROTATE = 8,
    MSG_KEYS = 9,
    MSG_CERT = 10,
    MSG_RESULT = 11,
    MSG_SETTLED = 12
};
#define BIT(type) (1UL << (type))

/* Lengths without the tag */
#define ROTATE_LEN  (1U + 1U + 4U)
#define KEYS_LEN    (1U + 1U + 4U + ROT_PUBLIC_BYTES)
#define RESULT_LEN  (1U + 1U + 4U + 1U)
#define SETTLED_LEN (1U + 4U + 4U + 1U)

#define CERT_CHUNK 64U

/* Where the parts of a certificate begin, type byte included */
#define NODE_AT      1U
#define VERSION_AT   2U
#define PUBLIC_AT    6U
#define SIGNATURE_AT (PUBLIC_AT + ROT_PUBLIC_BYTES)

static const uint8_t CERT_DOMAIN[] = {'S', 'e', 'c', 'u', 'r', 'e', 'C', 'A', 'N', '-',
                                      'P', 'Q', ' ', 'c', 'e', 'r', 't', ' ', 'v', '1'};
static const uint8_t MAC_DOMAIN[16] = {'S', 'e', 'c', 'u', 'r', 'e', 'C', 'A',
                                       'N', '-', 'P', 'Q', ' ', 'r', 'o', 't'};
#define MSG_AT (sizeof MAC_DOMAIN + 1U) /* In the work buffer, after the sender */

_Static_assert(1U + ROT_CERT_BYTES <= ISOTP_MAX_MESSAGE, "a certificate must fit ISO-TP's buffers");

static bool is_a(const rot_t *rot)
{
    return rot->config.node == 'A';
}

static uint32_t index_of(char node)
{
    return node == 'A' ? 0U : 1U;
}

static uint32_t get_u32(const uint8_t *p)
{
    return p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void put_u32(uint8_t *p, uint32_t value)
{
    for (uint32_t i = 0; i < 4U; i++) {
        p[i] = (uint8_t)(value >> (8U * i));
    }
}

static void report(rot_t *rot, const char *state, rot_code_t code, char node, uint32_t version, uint32_t now_us)
{
    rot_event_t event = rot->times;

    event.state = state;
    event.code = code;
    event.node = node;
    event.version = version;
    event.total_us = now_us - rot->started;
    rot->config.event(&event);
}

static void enter(rot_t *rot, int phase, uint32_t now_us)
{
    rot->phase = phase;
    rot->since = now_us;
}

/* --- Which set the handshake uses --- */

static hs_keys_t keys_of(const nvm_record_t *set)
{
    return (hs_keys_t){.own_dk = set->keys.own_dk,
                       .peer_ek = set->keys.peer_ek,
                       .own_x = set->keys.own_x,
                       .peer_x = set->keys.peer_x};
}

/* Node A tells node B which set it uses whenever there could be a doubt. */
static void update_announcement(rot_t *rot)
{
    bool doubt = rot->active == &rot->pending || rot->sets.other != NULL;

    if (is_a(rot)) {
        hs_announce(rot->config.hs, doubt ? rot->active->versions : NULL);
    }
}

static void select_set(rot_t *rot, const nvm_record_t *set, uint32_t now_us)
{
    if (set != rot->active) {
        const hs_keys_t keys = keys_of(set);

        rot->active = set;
        hs_set_keys(rot->config.hs, &keys, now_us);
    }
    update_announcement(rot);
}

static bool same_versions(const nvm_record_t *set, const uint32_t versions[2])
{
    return set != NULL && set->versions[0] == versions[0] && set->versions[1] == versions[1];
}

/* --- End of a rotation --- */

static void drop_pending(rot_t *rot, uint32_t now_us)
{
    if (rot->active == &rot->pending) {
        select_set(rot, rot->sets.best, now_us);
    }
    if (rot->session_set == &rot->pending) {
        rot->session_set = NULL;
    }
    secmem_zero(&rot->pending, sizeof rot->pending);
    hs_forget_prepared(rot->config.hs);
    rot->public_known = false;
    rot->public_sent = 0;
    rot->to_send &= ~(BIT(MSG_ROTATE) | BIT(MSG_KEYS));
    enter(rot, ROT_IDLE, now_us);
}

/* The old keys stay, the new ones are gone. */
static void fail(rot_t *rot, rot_code_t code, uint32_t now_us)
{
    drop_pending(rot, now_us);
    report(rot, "FAILED", code, rot->target, rot->version, now_us);
}

/* --- Messages with a tag --- */

/* Completes and sends the message that the caller has put at MSG_AT. */
static bool send_sealed(rot_t *rot, uint32_t len, uint32_t now_us)
{
    uint8_t *w = rot->work;

    memcpy(w, MAC_DOMAIN, sizeof MAC_DOMAIN);
    w[sizeof MAC_DOMAIN] = (uint8_t)rot->config.node;
    return cmac_hw_sign(hs_session(rot->config.hs), w, MSG_AT + len, w + MSG_AT + len, HS_TAG_BYTES) &&
           isotp_send(rot->config.tp, w + MSG_AT, len + HS_TAG_BYTES, now_us);
}

static bool open_sealed(rot_t *rot, const uint8_t *msg, size_t len, uint32_t expected_len)
{
    const cmac_hw_t *session = hs_session(rot->config.hs);
    uint8_t *w = rot->work;

    if (session == NULL || len != expected_len + HS_TAG_BYTES) {
        return false;
    }
    memcpy(w, MAC_DOMAIN, sizeof MAC_DOMAIN);
    w[sizeof MAC_DOMAIN] = is_a(rot) ? 'B' : 'A';
    memcpy(w + MSG_AT, msg, expected_len);
    return cmac_hw_verify(session, w, MSG_AT + expected_len, msg + expected_len, HS_TAG_BYTES);
}

static bool in_flash(const rot_t *rot, const nvm_record_t *set)
{
    return set != NULL && set != &rot->pending;
}

/* Sends at most one message, when neither the handshake nor an earlier message needs ISO-TP. */
static void poll_sending(rot_t *rot, uint32_t now_us)
{
    uint8_t *m = rot->work + MSG_AT;
    uint32_t type;
    uint32_t len = 0;

    if (rot->to_send == 0U || hs_uses_link(rot->config.hs) || isotp_tx_status(rot->config.tp) == ISOTP_BUSY) {
        return;
    }
    if (hs_session(rot->config.hs) == NULL) {
        rot->to_send = 0;
        return;
    }
    for (type = MSG_ROTATE; (rot->to_send & BIT(type)) == 0U; type++) {
    }
    rot->to_send &= ~BIT(type);
    m[0] = (uint8_t)type;
    if (type == MSG_SETTLED) {
        if (!in_flash(rot, rot->session_set)) {
            return;
        }
        put_u32(&m[1], rot->session_set->versions[0]);
        put_u32(&m[5], rot->session_set->versions[1]);
        m[9] = rot->sets.other != NULL ? 1U : 0U;
        len = SETTLED_LEN;
    } else if (type == MSG_RESULT) {
        m[1] = (uint8_t)rot->result_node;
        put_u32(&m[2], rot->result_version);
        m[6] = (uint8_t)rot->result;
        len = RESULT_LEN;
    } else {
        m[1] = (uint8_t)rot->target;
        put_u32(&m[2], rot->version);
        len = ROTATE_LEN;
        if (type == MSG_KEYS) {
            memcpy(&m[6], rot->public_keys, ROT_PUBLIC_BYTES);
            len = KEYS_LEN;
        }
    }
    (void)send_sealed(rot, len, now_us); /* If it fails, a time limit ends the rotation */
}

static void send_result(rot_t *rot, rot_code_t code, char node, uint32_t version)
{
    rot->result = code;
    rot->result_node = node;
    rot->result_version = version;
    rot->to_send |= BIT(MSG_RESULT);
}

/* --- Start --- */

static rot_code_t begin(rot_t *rot, char target, uint32_t version, uint32_t now_us)
{
    if (target != 'A' && target != 'B') {
        return ROT_WRONG_NODE;
    }
    if (hs_session(rot->config.hs) == NULL || rot->sets.best == NULL) {
        return ROT_NO_SESSION;
    }
    /* With two sets there is no free slot; that is over as soon as the peer has said SETTLED. */
    if (rot->sets.other != NULL || rot->active == &rot->pending || rot->phase == ROT_COMMIT) {
        return ROT_BUSY;
    }
    if (version <= rot->sets.best->versions[index_of(target)]) {
        return ROT_OLD_VERSION;
    }
    if (nvm_load_anchor() == NULL) {
        return ROT_NO_ANCHOR;
    }
    if (rot->phase != ROT_IDLE) {
        fail(rot, ROT_INTERRUPTED, now_us);
    }
    rot->target = target;
    rot->version = version;
    rot->started = now_us;
    rot->peer_ok = false;
    rot->trying = false;
    rot->tries = 0;
    rot->public_known = false;
    rot->public_sent = 0;
    memset(&rot->times, 0, sizeof rot->times);
    enter(rot, target == rot->config.node ? ROT_MAKE_MLKEM : is_a(rot) ? ROT_WAIT_KEYS : ROT_WAIT_CERT, now_us);
    return ROT_OK;
}

rot_code_t rot_start(rot_t *rot, char target, uint32_t version, uint32_t now_us)
{
    rot_code_t code = begin(rot, target, version, now_us);

    if (code == ROT_OK) {
        rot->to_send |= BIT(MSG_ROTATE);
    }
    return code;
}

/* New static key pairs; the pending set takes the peer's keys from the stored one. In two steps, so that node
 * A's SPEED_CMD is not held up for longer than by a handshake. */
static void make_keys(rot_t *rot, uint32_t now_us)
{
    nvm_keys_t *keys = &rot->pending.keys;
    uint32_t start = rot->config.cycles();
    bool ok;

    if (rot->phase == ROT_MAKE_MLKEM) {
        ok = mlkem_keypair(rot->public_keys, keys->own_dk) == MLKEM_OK;
        rot->phase = ROT_MAKE_X25519;
    } else {
        ok = x25519_keypair(keys->own_x, rot->public_keys + MLKEM_EK_BYTES);
        memcpy(keys->peer_ek, rot->sets.best->keys.peer_ek, sizeof keys->peer_ek);
        memcpy(keys->peer_x, rot->sets.best->keys.peer_x, sizeof keys->peer_x);
        memcpy(rot->pending.versions, rot->sets.best->versions, sizeof rot->pending.versions);
        rot->pending.versions[index_of(rot->target)] = rot->version;
        rot->public_known = true;
        enter(rot, ROT_WAIT_CERT, now_us);
    }
    rot->times.keygen_cycles += rot->config.cycles() - start;
    if (!ok) {
        fail(rot, ROT_HARDWARE, now_us);
        if (!is_a(rot)) {
            send_result(rot, ROT_HARDWARE, rot->target, rot->version);
        }
    } else if (rot->phase == ROT_WAIT_CERT) {
        if (!is_a(rot)) {
            rot->to_send |= BIT(MSG_KEYS);
        }
        report(rot, "KEYS", ROT_OK, rot->target, rot->version, now_us);
    }
}

bool rot_take_public(rot_t *rot, uint32_t max, uint32_t *offset, const uint8_t **data, uint32_t *len)
{
    uint32_t left = ROT_PUBLIC_BYTES - rot->public_sent;

    if (!rot->public_known || left == 0U) {
        return false;
    }
    *offset = rot->public_sent;
    *data = rot->public_keys + rot->public_sent;
    *len = left < max ? left : max;
    rot->public_sent += *len;
    return true;
}

/* --- Certificate --- */

/* What can be judged without the signature. */
static rot_code_t judge_header(const rot_t *rot)
{
    char node = (char)rot->cert[NODE_AT];
    bool waiting = rot->phase == ROT_WAIT_CERT;

    if ((node != 'A' && node != 'B') || (waiting && node != rot->target)) {
        return ROT_WRONG_NODE;
    }
    if (rot->sets.best == NULL ||
        get_u32(&rot->cert[VERSION_AT]) <= rot->sets.best->versions[index_of(node)]) {
        return ROT_OLD_VERSION;
    }
    return ROT_OK;
}

/* The signature is right: does the certificate belong to the rotation under way? */
static rot_code_t judge_content(const rot_t *rot)
{
    if (rot->phase != ROT_WAIT_CERT || get_u32(&rot->cert[VERSION_AT]) != rot->version ||
        (char)rot->cert[NODE_AT] != rot->target) {
        return ROT_NO_ROTATION;
    }
    if (rot->public_known && !secmem_equal(&rot->cert[PUBLIC_AT], rot->public_keys, ROT_PUBLIC_BYTES)) {
        return ROT_WRONG_KEYS;
    }
    return ROT_OK;
}

static void accept_certificate(rot_t *rot, uint32_t now_us)
{
    nvm_keys_t *keys = &rot->pending.keys;

    if (rot->target != rot->config.node) {
        rot->pending = *rot->sets.best;
        memcpy(keys->peer_ek, &rot->cert[PUBLIC_AT], sizeof keys->peer_ek);
        memcpy(keys->peer_x, &rot->cert[PUBLIC_AT + MLKEM_EK_BYTES], sizeof keys->peer_x);
        rot->pending.versions[index_of(rot->target)] = rot->version;
    }
    /* Ahead of the handshake: node B would otherwise need the time for this and for HELLO in one go, too long for
     * its receive ring at high frame rates. Node A waits for RESULT before it starts. */
    const hs_keys_t next = keys_of(&rot->pending);
    hs_prepare_keys(rot->config.hs, &next);
    enter(rot, is_a(rot) ? ROT_WAIT_RESULT : ROT_READY, now_us);
}

static void finish_check(rot_t *rot, rot_code_t code, uint32_t now_us)
{
    char node = (char)rot->cert[NODE_AT];
    uint32_t version = get_u32(&rot->cert[VERSION_AT]);

    rot->cert_state = CERT_NONE;
    rot->verdicts[code]++;
    if (!is_a(rot)) {
        send_result(rot, code, node, version);
    }
    report(rot, "CERT", code, node, version, now_us);
    if (code == ROT_OK) {
        accept_certificate(rot, now_us);
    } else if (rot->phase == ROT_WAIT_CERT) {
        fail(rot, code, now_us);
    }
}

static void begin_check(rot_t *rot, uint32_t now_us)
{
    const kdf_part_t signed_part[] = {{CERT_DOMAIN, sizeof CERT_DOMAIN},
                                      {&rot->cert[NODE_AT], SIGNATURE_AT - NODE_AT}};
    const uint8_t *anchor = nvm_load_anchor();
    uint32_t start = rot->config.cycles();
    rot_code_t code = judge_header(rot);

    rot->times.verify_cycles = 0;
    rot->times.verify_us = 0;
    rot->cert_since = now_us;
    if (code != ROT_OK || anchor == NULL) {
        finish_check(rot, code != ROT_OK ? code : ROT_NO_ANCHOR, now_us);
        return;
    }
    lms_hss_begin(&rot->check, rot->config.hash, anchor, signed_part, 2U, &rot->cert[SIGNATURE_AT],
                  LMS_HSS_H15_W8_BYTES);
    rot->times.verify_cycles = rot->config.cycles() - start;
    rot->cert_state = CERT_CHECKING;
}

static void poll_certificate(rot_t *rot, uint32_t now_us)
{
    if (rot->cert_state == CERT_CHECKING) {
        uint32_t start = rot->config.cycles();
        lms_result_t result = lms_step(&rot->check, ROT_HASHES_PER_POLL);

        rot->times.verify_cycles += rot->config.cycles() - start;
        if (result != LMS_BUSY) {
            rot->times.verify_us = now_us - rot->cert_since;
            finish_check(rot,
                         result == LMS_GOOD  ? judge_content(rot)
                         : result == LMS_BAD ? ROT_BAD_SIGNATURE
                                             : ROT_HARDWARE,
                         now_us);
        }
    } else if (rot->cert_state == CERT_FORWARD) {
        /* ISO-TP copies the message; the check then overwrites the signature. */
        if (!hs_uses_link(rot->config.hs) && isotp_send(rot->config.tp, rot->cert, sizeof rot->cert, now_us)) {
            begin_check(rot, now_us);
        }
    } else if (rot->cert_state == CERT_RECEIVING && now_us - rot->cert_since >= ROT_CLI_US) {
        rot->cert_state = CERT_NONE;
    }
}

static rot_answer_t cert_answer(rot_t *rot, bool ok, const char *state)
{
    if (!ok && rot->cert_state == CERT_RECEIVING) {
        rot->cert_state = CERT_NONE;
    }
    return (rot_answer_t){.ok = ok, .state = state, .received = rot->cert_received};
}

rot_answer_t rot_cert_command(rot_t *rot, const char *args, uint32_t now_us)
{
    uint8_t *cert = &rot->cert[NODE_AT];
    uint8_t expected[KDF_HASH_BYTES];
    uint8_t actual[KDF_HASH_BYTES];
    const kdf_part_t part = {cert, ROT_CERT_BYTES};
    uint32_t offset;
    size_t n;

    if (rot->cert_state == CERT_FORWARD || rot->cert_state == CERT_CHECKING) {
        return cert_answer(rot, false, "BUSY");
    }
    if (parse_word(&args, "BEGIN")) {
        rot->cert_received = 0;
        rot->cert_since = now_us;
        rot->cert[0] = MSG_CERT;
        rot->cert_state = CERT_RECEIVING;
        return cert_answer(rot, true, "OK");
    }
    if (rot->cert_state != CERT_RECEIVING) {
        return cert_answer(rot, false, "NOT_STARTED");
    }
    rot->cert_since = now_us;
    if (parse_word(&args, "DATA")) {
        uint32_t left = ROT_CERT_BYTES - rot->cert_received;

        if (!parse_uint(&args, ROT_CERT_BYTES, &offset) || offset != rot->cert_received) {
            return cert_answer(rot, false, "BAD_OFFSET");
        }
        n = parse_hex(args, cert + offset, left < CERT_CHUNK ? left : CERT_CHUNK);
        rot->cert_received += (uint32_t)n;
        return cert_answer(rot, n > 0U, n > 0U ? "OK" : "BAD_DATA");
    }
    if (parse_word(&args, "COMMIT")) {
        if (rot->cert_received != ROT_CERT_BYTES) {
            return cert_answer(rot, false, "INCOMPLETE");
        }
        if (parse_hex(args, expected, sizeof expected) != sizeof expected || !kdf_sha256(&part, 1U, actual) ||
            !secmem_equal(actual, expected, sizeof actual)) {
            return cert_answer(rot, false, "BAD_HASH");
        }
        rot->cert_state = CERT_FORWARD;
        return cert_answer(rot, true, "OK");
    }
    return cert_answer(rot, false, "UNKNOWN");
}

/* --- Commit --- */

static void finish_commit(rot_t *rot, const nvm_record_t *stored, uint32_t now_us)
{
    const hs_keys_t keys = keys_of(stored);

    if (rot->session_set == &rot->pending) {
        rot->session_set = stored;
    }
    rot->sets.other = rot->sets.best;
    rot->sets.best = stored;
    rot->active = stored;
    hs_move_keys(rot->config.hs, &keys);
    update_announcement(rot);
    rot->times.commit_us = now_us - rot->since;
    rot->settled_sent = false;
    drop_pending(rot, now_us);
    report(rot, "COMMITTED", ROT_OK, rot->target, rot->version, now_us);
}

static void poll_commit(rot_t *rot, uint32_t now_us)
{
    const nvm_record_t *stored;
    nvm_status_t status = nvm_write_step(&rot->writer, &stored);

    if (status == NVM_OK) {
        finish_commit(rot, stored, now_us);
    } else if (status != NVM_BUSY) {
        /* The peer may have stored the new set, but it keeps the old one too: go back to that. */
        fail(rot, ROT_HARDWARE, now_us);
        nvm_tidy(rot->config.node);
        if (is_a(rot)) {
            (void)hs_start(rot->config.hs, now_us);
        }
    }
}

/* The peer holds the set of this session in its flash, and so do we: the other one is not needed any more. */
static void settle(rot_t *rot, uint32_t now_us)
{
    const nvm_record_t *drop = rot->session_set == rot->sets.best ? rot->sets.other : rot->sets.best;
    bool ok;

    rot->sets.best = rot->session_set;
    rot->sets.other = NULL;
    select_set(rot, rot->sets.best, now_us);
    ok = nvm_erase(drop);
    report(rot, "SETTLED", ok ? ROT_OK : ROT_HARDWARE, rot->target, rot->version, now_us);
}

static void poll_settling(rot_t *rot, uint32_t now_us)
{
    if (rot->sets.other != NULL && in_flash(rot, rot->session_set) && rot->phase == ROT_IDLE &&
        (!rot->settled_sent || now_us - rot->settled_at >= ROT_SETTLE_US)) {
        rot->settled_sent = true;
        rot->settled_at = now_us;
        rot->to_send |= BIT(MSG_SETTLED);
    }
}

/* --- Received messages --- */

static void receive_rotate(rot_t *rot, const uint8_t *m, uint32_t now_us)
{
    char target = (char)m[1];
    uint32_t version = get_u32(&m[2]);
    rot_code_t code = begin(rot, target, version, now_us);

    if (code != ROT_OK) {
        send_result(rot, code, target, version);
    }
}

static void receive_keys(rot_t *rot, const uint8_t *m, uint32_t now_us)
{
    if (rot->phase == ROT_WAIT_KEYS && (char)m[1] == rot->target && get_u32(&m[2]) == rot->version) {
        memcpy(rot->public_keys, &m[6], ROT_PUBLIC_BYTES);
        rot->public_known = true;
        enter(rot, ROT_WAIT_CERT, now_us);
        report(rot, "KEYS", ROT_OK, rot->target, rot->version, now_us);
    }
}

static void receive_result(rot_t *rot, const uint8_t *m, uint32_t now_us)
{
    bool waiting = rot->phase != ROT_IDLE && rot->phase != ROT_READY && rot->phase != ROT_COMMIT;

    if (!waiting || (char)m[1] != rot->target || get_u32(&m[2]) != rot->version) {
        return;
    }
    if (m[6] == ROT_OK) {
        rot->peer_ok = true;
    } else {
        fail(rot, m[6] < ROT_CODES ? (rot_code_t)m[6] : ROT_HARDWARE, now_us);
    }
}

static void receive_settled(rot_t *rot, const uint8_t *m, uint32_t now_us)
{
    const uint32_t versions[2] = {get_u32(&m[1]), get_u32(&m[5])};

    if (rot->phase == ROT_COMMIT || !in_flash(rot, rot->session_set) ||
        !same_versions(rot->session_set, versions)) {
        return; /* It comes again */
    }
    if (m[9] != 0U) {
        rot->to_send |= BIT(MSG_SETTLED);
    }
    if (rot->sets.other != NULL) {
        settle(rot, now_us);
    }
}

static void receive_use(rot_t *rot, const uint8_t *msg, uint32_t now_us)
{
    const uint32_t versions[2] = {get_u32(&msg[1]), get_u32(&msg[5])};

    if (rot->phase == ROT_COMMIT || rot->sets.best == NULL) {
        return;
    }
    if (rot->phase == ROT_READY && same_versions(&rot->pending, versions)) {
        select_set(rot, &rot->pending, now_us);
    } else if (same_versions(rot->sets.best, versions)) {
        select_set(rot, rot->sets.best, now_us);
    } else if (same_versions(rot->sets.other, versions)) {
        select_set(rot, rot->sets.other, now_us);
    }
}

static void receive_cert(rot_t *rot, const uint8_t *msg, size_t len, uint32_t now_us)
{
    if (rot->cert_state != CERT_NONE) {
        return; /* One at a time */
    }
    memset(rot->cert, 0, sizeof rot->cert);
    memcpy(rot->cert, msg, len < sizeof rot->cert ? len : sizeof rot->cert);
    if (len != sizeof rot->cert) {
        finish_check(rot, ROT_BAD_LENGTH, now_us);
    } else {
        begin_check(rot, now_us);
    }
}

bool rot_receive(rot_t *rot, const uint8_t *msg, size_t len, uint32_t now_us)
{
    const uint8_t *m = rot->work + MSG_AT;
    bool a = is_a(rot);

    if (msg[0] < MSG_USE) {
        return false;
    }
    if (msg[0] == MSG_USE && !a && len == HS_USE_LEN) {
        receive_use(rot, msg, now_us);
    } else if (msg[0] == MSG_CERT && !a) {
        receive_cert(rot, msg, len, now_us);
    } else if (msg[0] == MSG_ROTATE && !a && open_sealed(rot, msg, len, ROTATE_LEN)) {
        receive_rotate(rot, m, now_us);
    } else if (msg[0] == MSG_KEYS && a && open_sealed(rot, msg, len, KEYS_LEN)) {
        receive_keys(rot, m, now_us);
    } else if (msg[0] == MSG_RESULT && a && open_sealed(rot, msg, len, RESULT_LEN)) {
        receive_result(rot, m, now_us);
    } else if (msg[0] == MSG_SETTLED && open_sealed(rot, msg, len, SETTLED_LEN)) {
        receive_settled(rot, m, now_us);
    }
    return true;
}

/* --- The handshake's side --- */

void rot_session_changed(rot_t *rot, uint32_t now_us)
{
    rot->session_set = rot->active;
    rot->settled_sent = false;
    rot->to_send = 0; /* What was due belonged to the old session */
    if (rot->phase == ROT_COMMIT) {
        return;
    }
    if (rot->active == &rot->pending) {
        nvm_write_begin(&rot->writer, rot->config.node, &rot->pending, rot->sets.best);
        enter(rot, ROT_COMMIT, now_us);
    } else if (rot->phase != ROT_IDLE) {
        fail(rot, ROT_INTERRUPTED, now_us);
    }
}

static void try_other_set(rot_t *rot, uint32_t now_us)
{
    if (rot->sets.other != NULL) {
        select_set(rot, rot->active == rot->sets.best ? rot->sets.other : rot->sets.best, now_us);
    }
}

void rot_handshake_result(rot_t *rot, hs_result_t result, uint32_t now_us)
{
    /* On node A, INTERRUPTED comes from a change of keys, not from the peer. */
    if (result == HS_OK || (is_a(rot) && result == HS_INTERRUPTED) || rot->phase == ROT_COMMIT ||
        rot->sets.best == NULL) {
        return;
    }
    if (is_a(rot)) {
        if (rot->active != &rot->pending) {
            try_other_set(rot, now_us);
        } else if (++rot->tries >= ROT_HANDSHAKES) {
            fail(rot, ROT_NOT_CONFIRMED, now_us);
        }
    } else if (result == HS_BAD_CONFIRM) { /* Another key than node A's; other failures say nothing about it */
        if (rot->active == &rot->pending) {
            select_set(rot, rot->sets.best, now_us); /* Until the next USE */
        } else {
            try_other_set(rot, now_us);
        }
    }
}

/* --- Interface --- */

static void poll_limits(rot_t *rot, uint32_t now_us)
{
    uint32_t limit = rot->phase == ROT_WAIT_KEYS     ? ROT_KEYS_US
                     : rot->phase == ROT_WAIT_CERT   ? ROT_CERT_US
                     : rot->phase == ROT_WAIT_RESULT ? ROT_RESULT_US
                                                     : ROT_READY_US;

    if (rot->phase == ROT_IDLE || rot->phase == ROT_COMMIT || (rot->phase == ROT_READY && is_a(rot))) {
        return; /* On node A, the number of tries limits READY */
    }
    if (now_us - rot->since >= limit) {
        fail(rot, ROT_TIMEOUT, now_us);
    }
}

void rot_poll(rot_t *rot, uint32_t now_us)
{
    switch (rot->phase) {
        case ROT_MAKE_MLKEM:
        case ROT_MAKE_X25519:
            make_keys(rot, now_us);
            break;
        case ROT_WAIT_RESULT:
            if (rot->peer_ok) {
                enter(rot, ROT_READY, now_us);
            }
            break;
        case ROT_READY:
            if (is_a(rot) && !rot->trying && !hs_uses_link(rot->config.hs)) {
                rot->trying = true;
                select_set(rot, &rot->pending, now_us);
                (void)hs_start(rot->config.hs, now_us);
            }
            break;
        case ROT_COMMIT:
            poll_commit(rot, now_us);
            break;
        default:
            break;
    }
    poll_certificate(rot, now_us);
    poll_settling(rot, now_us);
    poll_sending(rot, now_us);
    poll_limits(rot, now_us);
}

void rot_init(rot_t *rot, const rot_config_t *config)
{
    secmem_zero(rot, sizeof *rot);
    rot->config = *config;
}

nvm_status_t rot_load(rot_t *rot, uint32_t now_us)
{
    uint32_t verdicts[ROT_CODES];
    const rot_config_t config = rot->config;
    nvm_status_t status;

    memcpy(verdicts, rot->verdicts, sizeof verdicts);
    rot_init(rot, &config);
    memcpy(rot->verdicts, verdicts, sizeof verdicts);
    nvm_tidy(config.node);
    status = nvm_load(config.node, &rot->sets);
    if (status == NVM_OK) {
        select_set(rot, rot->sets.best, now_us);
    } else {
        hs_announce(config.hs, NULL);
    }
    return status;
}

nvm_status_t rot_check(const rot_t *rot)
{
    nvm_sets_t sets;

    return in_flash(rot, rot->active) ? nvm_check(rot->config.node, rot->active)
                                      : nvm_load(rot->config.node, &sets);
}

bool rot_busy(const rot_t *rot)
{
    return rot->phase != ROT_IDLE;
}

void rot_versions(const rot_t *rot, uint32_t versions[2])
{
    versions[0] = rot->active != NULL ? rot->active->versions[0] : 0U;
    versions[1] = rot->active != NULL ? rot->active->versions[1] : 0U;
}

uint32_t rot_set_count(const rot_t *rot)
{
    return (rot->sets.best != NULL ? 1U : 0U) + (rot->sets.other != NULL ? 1U : 0U);
}

uint32_t rot_verdicts(const rot_t *rot, rot_code_t code)
{
    return rot->verdicts[code];
}

void rot_reset_counters(rot_t *rot)
{
    memset(rot->verdicts, 0, sizeof rot->verdicts);
}

const char *rot_code_name(rot_code_t code)
{
    static const char *const NAMES[ROT_CODES] = {
        "OK",        "BAD_LENGTH", "WRONG_NODE", "OLD_VERSION", "BAD_SIGNATURE", "NO_ROTATION",   "WRONG_KEYS",
        "NO_ANCHOR", "HARDWARE",   "BUSY",       "NO_SESSION",  "TIMEOUT",       "NOT_CONFIRMED", "INTERRUPTED"};

    return NAMES[code];
}
