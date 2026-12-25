#include "attack.h"

#include <string.h>

#include "board.h"
#include "node.h"
#include "secoc.h"

#define BURST 10U /* Old SPEED_CMD frames after each replayed handshake */

/* What a recorder on the bus holds of one session. */
typedef struct {
    bool valid;
    uint8_t hello[HS_HELLO_LEN];
    uint8_t ct_b[HS_CT_B_LEN];
    uint8_t confirm_a[HS_CONFIRM_LEN];
    uint8_t frames[BURST][SECOC_FRAME_BYTES]; /* The latest ones */
    uint32_t frame_count;
} recording_t;

static recording_t running;
static recording_t previous;

static attack_mode_t mode;
static secoc_key_t attacker_key; /* Random; no relation to any session */
static uint8_t latest[SECOC_FRAME_BYTES];
static uint8_t captured[SECOC_FRAME_BYTES];
static bool have_latest;
static uint32_t frames_waited;
static uint32_t step;
static uint32_t frames_sent;
static uint32_t handshakes_sent;

static const uint8_t EVIL_PAYLOAD[SECOC_PAYLOAD_BYTES] = {SPEED_MAX & 0xFFU, SPEED_MAX >> 8,
                                                          SPEED_FLAG_BRAKE, 0};

bool attack_set_mode(attack_mode_t new_mode)
{
    uint8_t key[CMAC_KEY_BYTES];
    cmac_hw_t random;

    mode = ATTACK_NONE;
    step = 0;
    frames_waited = 0;
    if (new_mode == ATTACK_SPOOF &&
        (randombytes(key, sizeof key) != 0 || !cmac_hw_init(&random, key) ||
         !secoc_key_init(&attacker_key, &random))) {
        return false;
    }
    memcpy(captured, latest, sizeof captured);
    mode = new_mode;
    return true;
}

attack_mode_t attack_mode(void)
{
    return mode;
}

const char *attack_name(attack_mode_t m)
{
    static const char *const NAMES[] = {"NORMAL", "SPOOF", "REPLAY", "TAMPER", "HS_REPLAY"};

    return NAMES[m];
}

static void record(const hs_t *hs, uint8_t type, uint8_t *to)
{
    size_t len;
    const uint8_t *msg = hs_sent_message(hs, type, &len);

    memcpy(to, msg, len);
}

void attack_new_session(const hs_t *hs)
{
    previous = running;
    record(hs, HS_MSG_HELLO, running.hello);
    record(hs, HS_MSG_CT_B, running.ct_b);
    record(hs, HS_MSG_CONFIRM_A, running.confirm_a);
    running.frame_count = 0;
    running.valid = true;
}

void attack_record_frame(const uint8_t *frame)
{
    memcpy(latest, frame, sizeof latest);
    have_latest = true;
    memcpy(running.frames[running.frame_count % BURST], frame, SECOC_FRAME_BYTES);
    running.frame_count++;
}

static bool send_frame(const uint8_t *content)
{
    can_frame_t frame = {.id = SECOC_SPEED_CMD.can_id, .len = SECOC_FRAME_BYTES};

    memcpy(frame.data, content, SECOC_FRAME_BYTES);
    if (!can_link_send(&frame)) {
        return false;
    }
    frames_sent++;
    return true;
}

static bool send_spoofed(uint32_t counter)
{
    uint8_t frame[SECOC_FRAME_BYTES];

    return secoc_sign(&attacker_key, SECOC_SPEED_CMD, EVIL_PAYLOAD, counter, frame) &&
           send_frame(frame);
}

static bool send_tampered(void)
{
    uint8_t frame[SECOC_FRAME_BYTES];

    memcpy(frame, latest, sizeof frame);
    memcpy(frame, EVIL_PAYLOAD, sizeof EVIL_PAYLOAD);
    return send_frame(frame);
}

/* One step of the replayed session: three handshake messages, then the old frames. The time between
 * two steps is long enough for node B's answer. */
static bool replay_step(isotp_t *tp)
{
    uint32_t now_us = board_micros();
    uint32_t burst = previous.frame_count < BURST ? previous.frame_count : BURST;
    bool ok;

    if (step == 0U) {
        ok = isotp_send(tp, previous.hello, sizeof previous.hello, now_us);
    } else if (step == 1U) {
        ok = isotp_send(tp, previous.ct_b, sizeof previous.ct_b, now_us);
    } else if (step == 2U) {
        ok = isotp_send(tp, previous.confirm_a, sizeof previous.confirm_a, now_us);
        handshakes_sent += ok ? 1U : 0U;
    } else {
        /* From the oldest one on. */
        ok = send_frame(previous.frames[(previous.frame_count - burst + step - 3U) % BURST]);
    }
    if (ok) {
        step = step + 1U < 3U + burst ? step + 1U : 0U;
    }
    return ok;
}

bool attack_poll(const hs_t *hs, isotp_t *tp, uint32_t next_counter)
{
    bool sent = false;

    if (mode == ATTACK_NONE || !have_latest) {
        return false;
    }
    if (mode == ATTACK_HS_REPLAY) {
        if (!hs_idle(hs)) {
            step = 0; /* Node A's own handshake goes first */
            return false;
        }
        if (!previous.valid || previous.frame_count == 0U) {
            return true;
        }
    }
    frames_waited++;
    if (frames_waited < ATTACK_PERIOD_FRAMES) {
        return false;
    }
    switch (mode) {
        case ATTACK_SPOOF:
            sent = send_spoofed(next_counter);
            break;
        case ATTACK_REPLAY:
            sent = send_frame(captured);
            break;
        case ATTACK_TAMPER:
            sent = send_tampered();
            break;
        default:
            sent = replay_step(tp);
            break;
    }
    if (sent) {
        frames_waited = 0;
    }
    return false;
}

uint32_t attack_frames_sent(void)
{
    return frames_sent;
}

uint32_t attack_handshakes_sent(void)
{
    return handshakes_sent;
}

void attack_reset_counters(void)
{
    frames_sent = 0;
    handshakes_sent = 0;
}
