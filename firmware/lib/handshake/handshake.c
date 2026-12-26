#include "handshake.h"

#include <string.h>

#include "secmem.h"

#define ROLE_A 0x41U /* 'A' */
#define ROLE_B 0x42U /* 'B' */

static const uint8_t INFO[] = {'S', 'e', 'c', 'u', 'r', 'e', 'C', 'A',
                               'N', '-', 'P', 'Q', ' ', 'v', '1'};

/* Forgets everything about the current attempt that is or depends on a secret. */
static void wipe_attempt(hs_t *hs)
{
    secmem_zero(hs->ss_1, sizeof hs->ss_1);
    secmem_zero(hs->transcript_hash, sizeof hs->transcript_hash);
    cmac_hw_clear(&hs->pending);
    hs->expected = HS_MSG_NONE;
    hs->to_send = HS_MSG_NONE;
    hs->sending = HS_MSG_NONE;
}

static uint32_t frame_count(const hs_t *hs)
{
    isotp_stats_t stats;

    isotp_get_stats(hs->config.tp, &stats);
    return stats.frames_sent + stats.frames_received;
}

static void begin_attempt(hs_t *hs, uint32_t now_us)
{
    wipe_attempt(hs);
    isotp_reset(hs->config.tp);
    memset(&hs->current, 0, sizeof hs->current);
    hs->attempts++;
    hs->sent = 0;
    hs->started = now_us;
    hs->frames_before = frame_count(hs);
    hs->phase = HS_RUNNING;
}

static void report(hs_t *hs, hs_result_t result, uint32_t now_us)
{
    hs->finished = hs->current;
    hs->finished.result = result;
    hs->finished.session = hs->session_count;
    hs->finished.attempts = hs->attempts;
    hs->finished.total_us = now_us - hs->started;
    hs->finished.frames = frame_count(hs) - hs->frames_before;
    hs->report_ready = true;
    if (result == HS_OK) {
        hs->attempts = 0;
    }
}

static void fail(hs_t *hs, hs_result_t result, uint32_t now_us)
{
    report(hs, result, now_us);
    wipe_attempt(hs);
    isotp_reset(hs->config.tp);
    hs->phase = HS_WAITING;
}

/* --- Cryptographic steps. On an error their outputs are zero. --- */

static hs_result_t map_mlkem(mlkem_status_t status)
{
    switch (status) {
        case MLKEM_OK:
            return HS_OK;
        case MLKEM_ERR_RNG:
            return HS_ERR_TRNG;
        case MLKEM_ERR_KEY:
            return HS_ERR_KEY;
        default:
            return HS_ERR_CRYPTO;
    }
}

static hs_result_t encaps(hs_t *hs, uint8_t *ct, uint8_t ss[MLKEM_SS_BYTES])
{
    uint32_t start = hs->config.cycles();
    hs_result_t result = map_mlkem(mlkem_encaps(ct, ss, hs->config.peer_ek));

    hs->current.encaps_cycles = hs->config.cycles() - start;
    return result;
}

static hs_result_t decaps(hs_t *hs, const uint8_t *ct, uint8_t ss[MLKEM_SS_BYTES])
{
    uint32_t start = hs->config.cycles();
    hs_result_t result = map_mlkem(mlkem_decaps(ss, ct, hs->config.own_dk));

    hs->current.decaps_cycles = hs->config.cycles() - start;
    return result;
}

/* Transcript hash and session key, from the three stored messages and both shared secrets. */
static hs_result_t derive(hs_t *hs, const uint8_t ss_1[MLKEM_SS_BYTES],
                          const uint8_t ss_2[MLKEM_SS_BYTES])
{
    const kdf_part_t transcript[] = {
        {hs->hello, sizeof hs->hello}, {hs->ct_a, sizeof hs->ct_a}, {hs->ct_b, sizeof hs->ct_b}};
    const kdf_part_t ikm[] = {{ss_1, MLKEM_SS_BYTES}, {ss_2, MLKEM_SS_BYTES}};
    const kdf_part_t info[] = {{INFO, sizeof INFO},
                               {hs->transcript_hash, sizeof hs->transcript_hash}};
    uint8_t salt[2U * HS_NONCE_BYTES];
    uint8_t key[CMAC_KEY_BYTES];
    uint32_t start = hs->config.cycles();
    bool ok;

    memcpy(salt, &hs->hello[1], HS_NONCE_BYTES);
    memcpy(salt + HS_NONCE_BYTES, &hs->ct_a[1U + MLKEM_CT_BYTES], HS_NONCE_BYTES);
    ok = kdf_sha256(transcript, 3U, hs->transcript_hash) &&
         kdf_hkdf(salt, sizeof salt, ikm, 2U, info, 2U, key, sizeof key);
    hs->current.kdf_cycles = hs->config.cycles() - start;
    ok = ok && cmac_hw_init(&hs->pending, key);
    secmem_zero(key, sizeof key);
    return ok ? HS_OK : HS_ERR_CRYPTO;
}

/* --- Own messages --- */

static void confirm_input(const hs_t *hs, uint8_t role, uint8_t input[1U + KDF_HASH_BYTES])
{
    input[0] = role;
    memcpy(input + 1, hs->transcript_hash, KDF_HASH_BYTES);
}

static hs_result_t send_message(hs_t *hs, uint8_t type, uint32_t now_us)
{
    uint8_t confirm[HS_CONFIRM_LEN] = {type};
    uint8_t input[1U + KDF_HASH_BYTES];
    const uint8_t *msg = confirm;
    size_t len = sizeof confirm;

    if (type == HS_MSG_HELLO) {
        msg = hs->hello;
        len = sizeof hs->hello;
    } else if (type == HS_MSG_CT_A) {
        msg = hs->ct_a;
        len = sizeof hs->ct_a;
    } else if (type == HS_MSG_CT_B) {
        msg = hs->ct_b;
        len = sizeof hs->ct_b;
    } else {
        /* When node B confirms, the key is already its session key. */
        bool is_a = type == HS_MSG_CONFIRM_A;

        confirm_input(hs, is_a ? ROLE_A : ROLE_B, input);
        if (!cmac_hw_sign(is_a ? &hs->pending : &hs->session, input, sizeof input, &confirm[1],
                          HS_TAG_BYTES)) {
            return HS_ERR_CRYPTO;
        }
        if (is_a) {
            memcpy(hs->confirm_a, confirm, sizeof confirm);
            hs->confirm_sent = now_us;
        }
    }
    hs->send_start = hs->config.cycles();
    return isotp_send(hs->config.tp, msg, len, now_us) ? HS_OK : HS_ERR_SEND;
}

/* Starts the message that is due, if the previous one has left. */
static void poll_sending(hs_t *hs, uint32_t now_us)
{
    if (hs->sending != HS_MSG_NONE) {
        isotp_status_t status = isotp_tx_status(hs->config.tp);

        if (status == ISOTP_BUSY) {
            return;
        }
        if (status != ISOTP_DONE) {
            fail(hs, HS_ERR_SEND, now_us);
            return;
        }
        hs->current.send_cycles[hs->sent++] = hs->config.cycles() - hs->send_start;
        if (hs->sending == HS_MSG_CT_B) {
            hs->to_send = HS_MSG_CONFIRM_A;
        } else if (hs->sending == HS_MSG_CONFIRM_B) {
            report(hs, HS_OK, now_us);
            wipe_attempt(hs);
        }
        hs->sending = HS_MSG_NONE;
    }
    if (hs->to_send != HS_MSG_NONE) {
        hs_result_t result = send_message(hs, hs->to_send, now_us);

        hs->sending = hs->to_send;
        hs->to_send = HS_MSG_NONE;
        if (result != HS_OK) {
            fail(hs, result, now_us);
        }
    }
}

/* --- Steps of the protocol: each returns HS_OK if the attempt goes on --- */

static hs_result_t send_hello(hs_t *hs)
{
    hs->hello[0] = HS_MSG_HELLO;
    if (randombytes(&hs->hello[1], HS_NONCE_BYTES) != 0) {
        return HS_ERR_TRNG;
    }
    hs->to_send = HS_MSG_HELLO;
    hs->expected = HS_MSG_CT_A;
    return HS_OK;
}

static hs_result_t answer_hello(hs_t *hs)
{
    hs_result_t result;

    hs->ct_a[0] = HS_MSG_CT_A;
    if (randombytes(&hs->ct_a[1U + MLKEM_CT_BYTES], HS_NONCE_BYTES) != 0) {
        return HS_ERR_TRNG;
    }
    result = encaps(hs, &hs->ct_a[1], hs->ss_1);
    if (result == HS_OK) {
        hs->to_send = HS_MSG_CT_A;
        hs->expected = HS_MSG_CT_B;
    }
    return result;
}

static hs_result_t answer_ct_a(hs_t *hs)
{
    uint8_t ss_1[MLKEM_SS_BYTES];
    uint8_t ss_2[MLKEM_SS_BYTES] = {0};
    hs_result_t result = decaps(hs, &hs->ct_a[1], ss_1);

    hs->ct_b[0] = HS_MSG_CT_B;
    if (result == HS_OK) {
        result = encaps(hs, &hs->ct_b[1], ss_2);
    }
    if (result == HS_OK) {
        result = derive(hs, ss_1, ss_2);
    }
    secmem_zero(ss_1, sizeof ss_1);
    secmem_zero(ss_2, sizeof ss_2);
    if (result == HS_OK) {
        hs->to_send = HS_MSG_CT_B; /* CONFIRM_A follows */
        hs->expected = HS_MSG_CONFIRM_B;
    }
    return result;
}

static hs_result_t accept_ct_b(hs_t *hs)
{
    uint8_t ss_2[MLKEM_SS_BYTES];
    hs_result_t result = decaps(hs, &hs->ct_b[1], ss_2);

    if (result == HS_OK) {
        result = derive(hs, hs->ss_1, ss_2);
    }
    secmem_zero(ss_2, sizeof ss_2);
    secmem_zero(hs->ss_1, sizeof hs->ss_1);
    if (result == HS_OK) {
        hs->expected = HS_MSG_CONFIRM_A;
    }
    return result;
}

static hs_result_t check_confirm(hs_t *hs, const uint8_t *tag, uint8_t peer_role)
{
    uint8_t input[1U + KDF_HASH_BYTES];

    confirm_input(hs, peer_role, input);
    if (!cmac_hw_verify(&hs->pending, input, sizeof input, tag, HS_TAG_BYTES)) {
        return HS_BAD_CONFIRM;
    }
    hs->session = hs->pending;
    cmac_hw_clear(&hs->pending);
    hs->session_count++;
    hs->expected = HS_MSG_NONE;
    hs->phase = HS_DONE;
    if (!hs->config.initiator) {
        hs->to_send = HS_MSG_CONFIRM_B;
    }
    return HS_OK;
}

/* --- Messages from the peer --- */

static size_t message_len(uint8_t type)
{
    switch (type) {
        case HS_MSG_HELLO:
            return HS_HELLO_LEN;
        case HS_MSG_CT_A:
            return HS_CT_A_LEN;
        case HS_MSG_CT_B:
            return HS_CT_B_LEN;
        case HS_MSG_CONFIRM_A:
        case HS_MSG_CONFIRM_B:
            return HS_CONFIRM_LEN;
        case HS_MSG_REQUEST:
            return 1;
        default:
            return 0; /* No message has this length */
    }
}

/* Node A: true if this REQUEST is to be answered. */
static bool accept_request(hs_t *hs, uint32_t now_us)
{
    hs->request_seen = now_us;
    if (hs->phase != HS_DONE ||
        (hs->request_gap > 0U && now_us - hs->request_answered < hs->request_gap)) {
        return false;
    }
    if (hs->request_gap == 0U) {
        hs->request_gap = HS_REQUEST_GAP_US;
    } else if (hs->request_gap < HS_REQUEST_MAX_US) {
        hs->request_gap *= 2U;
    }
    hs->request_answered = now_us;
    return true;
}

static void poll_requests(hs_t *hs, uint32_t now_us)
{
    static const uint8_t REQUEST = HS_MSG_REQUEST;

    if (hs->config.initiator) {
        /* The quiet time is longer than the least gap, so that one is always kept. */
        if (hs->request_gap > 0U && now_us - hs->request_seen >= HS_REQUEST_QUIET_US) {
            hs->request_gap = 0;
        }
    } else if (hs->phase == HS_WAITING && !hs->session.ready &&
               (!hs->requested || now_us - hs->request_sent >= HS_REQUEST_US) &&
               isotp_send(hs->config.tp, &REQUEST, 1U, now_us)) {
        hs->requested = true;
        hs->request_sent = now_us;
    }
}

static void poll_receiving(hs_t *hs, uint32_t now_us)
{
    size_t len = 0;
    const uint8_t *msg = isotp_received(hs->config.tp, &len);
    uint8_t type;
    uint8_t confirm[HS_CONFIRM_LEN];
    hs_result_t result;

    if (msg == NULL) {
        return;
    }
    type = msg[0];
    if (type == HS_MSG_REQUEST && len == message_len(type) && hs->config.initiator) {
        isotp_release(hs->config.tp, now_us);
        if (accept_request(hs, now_us)) {
            (void)hs_start(hs, now_us);
        }
        return;
    }
    /* Node B answers a HELLO at any time; everything else must be the next message. */
    if (hs->phase == HS_STOPPED || len != message_len(type) ||
        !(type == hs->expected || (type == HS_MSG_HELLO && !hs->config.initiator))) {
        isotp_release(hs->config.tp, now_us);
        return;
    }
    if (type == HS_MSG_HELLO) {
        memcpy(hs->hello, msg, len);
        if (hs->phase == HS_RUNNING) {
            report(hs, HS_INTERRUPTED, now_us);
        }
        begin_attempt(hs, now_us); /* Also releases the message */
        hs->frames_before--;       /* The HELLO was one frame */
        result = answer_hello(hs);
    } else if (type == HS_MSG_CT_A) {
        memcpy(hs->ct_a, msg, len);
        isotp_release(hs->config.tp, now_us);
        result = answer_ct_a(hs);
    } else if (type == HS_MSG_CT_B) {
        memcpy(hs->ct_b, msg, len);
        isotp_release(hs->config.tp, now_us);
        result = accept_ct_b(hs);
    } else {
        memcpy(confirm, msg, len);
        isotp_release(hs->config.tp, now_us);
        result = check_confirm(hs, &confirm[1], type == HS_MSG_CONFIRM_A ? ROLE_A : ROLE_B);
        if (result == HS_OK && hs->config.initiator) {
            report(hs, HS_OK, now_us);
            wipe_attempt(hs);
        }
    }
    if (result != HS_OK) {
        fail(hs, result, now_us);
    }
}

/* --- Interface --- */

void hs_init(hs_t *hs, const hs_config_t *config)
{
    secmem_zero(hs, sizeof *hs);
    hs->config = *config;
    hs->phase = config->initiator ? HS_STOPPED : HS_WAITING;
    isotp_reset(config->tp);
}

bool hs_start(hs_t *hs, uint32_t now_us)
{
    hs_result_t result;

    if (!hs->config.initiator) {
        return false;
    }
    begin_attempt(hs, now_us);
    result = send_hello(hs);
    if (result != HS_OK) {
        fail(hs, result, now_us);
    }
    return true;
}

void hs_stop(hs_t *hs)
{
    wipe_attempt(hs);
    cmac_hw_clear(&hs->session);
    isotp_reset(hs->config.tp);
    hs->phase = HS_STOPPED;
}

void hs_poll(hs_t *hs, uint32_t now_us)
{
    poll_sending(hs, now_us);
    poll_receiving(hs, now_us);
    poll_sending(hs, now_us);
    if (hs->phase == HS_RUNNING && now_us - hs->started >= HS_RETRY_US) {
        fail(hs, HS_TIMEOUT, now_us);
    }
    if (hs->phase == HS_WAITING && hs->config.initiator && now_us - hs->started >= HS_RETRY_US) {
        (void)hs_start(hs, now_us);
    }
    poll_requests(hs, now_us);
}

const cmac_hw_t *hs_session(const hs_t *hs)
{
    return hs->session.ready ? &hs->session : NULL;
}

uint32_t hs_session_number(const hs_t *hs)
{
    return hs->session_count;
}

bool hs_idle(const hs_t *hs)
{
    return hs->phase == HS_DONE || hs->phase == HS_STOPPED;
}

bool hs_running(const hs_t *hs)
{
    return hs->phase == HS_RUNNING;
}

bool hs_peer_switching(const hs_t *hs, uint32_t now_us)
{
    return hs->phase == HS_RUNNING && hs->expected == HS_MSG_CONFIRM_B &&
           hs->to_send == HS_MSG_NONE && hs->sending != HS_MSG_CT_B &&
           now_us - hs->confirm_sent < HS_SWITCH_US;
}

const uint8_t *hs_sent_message(const hs_t *hs, uint8_t type, size_t *len)
{
    *len = message_len(type);
    switch (type) {
        case HS_MSG_HELLO:
            return hs->hello;
        case HS_MSG_CT_B:
            return hs->ct_b;
        case HS_MSG_CONFIRM_A:
            return hs->confirm_a;
        default:
            *len = 0;
            return NULL;
    }
}

bool hs_take_report(hs_t *hs, hs_report_t *out)
{
    if (!hs->report_ready) {
        return false;
    }
    *out = hs->finished;
    hs->report_ready = false;
    return true;
}

const char *hs_result_name(hs_result_t result)
{
    static const char *const NAMES[] = {"CONFIRMED", "TIMEOUT",    "BAD_CONFIRM", "ERR_TRNG",
                                        "ERR_KEY",   "ERR_CRYPTO", "ERR_SEND",    "INTERRUPTED"};

    return NAMES[result];
}
