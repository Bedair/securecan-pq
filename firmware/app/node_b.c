/* Node B: actuator and enforcement point. Every frame on 0x100 is verified before it can have any
 * effect. The button and the MODE command switch the protection off and on; the handshake and the
 * fail-safe stay.
 *
 * LD1 is the brake light: steady on = brake, off = no brake, fast blinking = fail-safe. */
#include <string.h>

#include "board.h"
#include "fail_safe.h"
#include "node.h"
#include "secoc.h"
#include "telemetry.h"

/* Accepted frames that arrive faster than this are counted but not all reported: at high frame rates the
 * serial port could not keep up. Their arrival counts, not when they are verified: after a long step of
 * the handshake, several frames that came 20 ms apart are verified at once. The gap holds on average: two
 * frames may follow each other closely, as node A's do when a step of the handshake delayed the first. */
#define REPORT_GAP_MS 10U

const node_t NODE = {.name = "B",
                     .initiator = false,
                     .hs_tx_id = 0x701U,
                     .rx_ids = {0x700U, 0x100U},
                     .rx_id_count = 2U};

/* The longest step of a handshake takes 22 ms: 44 frames at 2000 per second. */
#define RING_CAPACITY 64U

static can_short_frame_t speed_ring[RING_CAPACITY];
static secoc_rx_t receiver;
static bool has_session;
static bool protected_mode = true;
static bool valid_brake; /* In the last valid frame, whatever else node B obeys when unprotected */
static uint32_t last_report_slot; /* In board_cycles: the next report may follow REPORT_GAP_MS later */
static uint32_t next_counter;
static uint32_t lost; /* Frames missing between accepted ones, by their counters */
static uint32_t verdicts[SECOC_NO_SESSION + 1U];
static uint32_t acted_on_bad;
static uint32_t fail_safes;

/* --- Fail-safe (fail_safe.c does the work, in the timer interrupt) --- */

static void report_fail_safe(const char *why, uint32_t gap_us, uint32_t seen_us)
{
    telemetry_begin("fs");
    telemetry_uint("on", fail_safe_active() ? 1U : 0U);
    telemetry_str("why", why);
    telemetry_uint("gap_us", gap_us); /* Since the last valid frame arrived */
    telemetry_uint("seen_us", seen_us);
    (void)telemetry_end();
}

static void poll_fail_safe(void)
{
    fail_safe_trip_t trip;

    if (fail_safe_take_trip(&trip)) {
        fail_safes++;
        report_fail_safe("TIMEOUT", trip.tripped_us, trip.seen_us);
    }
    if (!has_session && !fail_safe_active()) {
        fail_safe_force();
        fail_safes++;
        report_fail_safe("NO_SESSION", fail_safe_gap_us(), fail_safe_gap_us());
    }
}

/* --- Frames --- */

static bool report_due(uint32_t received_at)
{
    uint32_t gap = REPORT_GAP_MS * (board_core_hz() / 1000U);
    uint32_t since = received_at - last_report_slot;

    if (since < gap) {
        return false;
    }
    /* After a pause, one more report may follow at once. */
    last_report_slot = since >= 2U * gap ? received_at - gap : last_report_slot + gap;
    return true;
}

static void report_frame(const uint8_t *frame, secoc_verdict_t verdict, bool act, uint32_t cycles)
{
    telemetry_begin("rx");
    telemetry_uint("id", SECOC_SPEED_CMD.can_id);
    telemetry_uint("ctr", secoc_counter(frame));
    telemetry_uint("spd", (uint32_t)frame[0] | ((uint32_t)frame[1] << 8));
    telemetry_uint("brk", (frame[2] & SPEED_FLAG_BRAKE) != 0U ? 1U : 0U);
    telemetry_uint("ok", verdict == SECOC_OK ? 1U : 0U);
    if (verdict != SECOC_OK) {
        telemetry_str("why", secoc_verdict_name(verdict));
    }
    telemetry_uint("act", act ? 1U : 0U);
    telemetry_uint("cyc", cycles);
    (void)telemetry_end();
}

void node_receive(const can_frame_t *frame)
{
    secoc_verdict_t verdict = SECOC_BAD_TAG;
    uint32_t cycles = 0;
    bool act;

    if (frame->id != SECOC_SPEED_CMD.can_id) {
        return;
    }
    if (frame->len == SECOC_FRAME_BYTES) { /* Any other length cannot carry a tag */
        uint32_t start = board_cycles();

        verdict = secoc_rx_verify(&receiver, SECOC_SPEED_CMD, frame->data);
        cycles = board_cycles() - start;
    }
    verdicts[verdict]++;
    if (verdict == SECOC_OK) {
        uint32_t counter = secoc_counter(frame->data);
        uint32_t gap_us = fail_safe_gap_us();
        bool was_active = fail_safe_active();

        valid_brake = (frame->data[2] & SPEED_FLAG_BRAKE) != 0U;
        lost += counter - (counter >= next_counter ? next_counter : 0U); /* Lower: a new session */
        next_counter = counter + 1U;
        if (fail_safe_feed(frame->received_at) && was_active) {
            report_fail_safe("VALID_FRAME", gap_us, gap_us);
        }
    }
    /* Unprotected, node B obeys anything; but nothing except a valid frame ends the fail-safe. */
    act = verdict == SECOC_OK || (!protected_mode && frame->len == SECOC_FRAME_BYTES);
    act = act && !fail_safe_active();
    if (act) {
        fail_safe_output(frame->data[0] | ((uint32_t)frame->data[1] << 8),
                         (frame->data[2] & SPEED_FLAG_BRAKE) != 0U);
        acted_on_bad += verdict != SECOC_OK ? 1U : 0U;
    }
    if (verdict != SECOC_OK || report_due(frame->received_at)) {
        report_frame(frame->data, verdict, act, cycles);
    }
}

bool node_init(void)
{
    return can_link_use_ring(SECOC_SPEED_CMD.can_id, speed_ring, RING_CAPACITY) &&
           fail_safe_init(); /* If it fails, the output stays safe for good */
}

void node_set_session(const hs_t *hs)
{
    has_session = hs != NULL;
    if (has_session) {
        secoc_rx_new_session(&receiver, hs_session(hs));
    } else {
        secoc_rx_clear(&receiver);
    }
}

static void report_mode(void)
{
    telemetry_begin("mode");
    telemetry_str("mode", protected_mode ? "PROTECTED" : "UNPROTECTED");
    (void)telemetry_end();
}

bool node_poll(const hs_t *hs, isotp_t *tp)
{
    (void)hs;
    (void)tp;
    if (board_button_pressed()) {
        protected_mode = !protected_mode;
        report_mode();
    }
    poll_fail_safe();
    return false;
}

bool node_standstill(void)
{
    return has_session && !fail_safe_active() && valid_brake;
}

bool node_set_mode(const char *name)
{
    if (strcmp(name, "PROTECTED") == 0) {
        protected_mode = true;
    } else if (strcmp(name, "UNPROTECTED") == 0) {
        protected_mode = false;
    } else {
        return false;
    }
    report_mode();
    return true;
}

void node_report(void)
{
    telemetry_begin("stat");
    telemetry_uint("ms", board_millis());
    telemetry_str("mode", protected_mode ? "PROTECTED" : "UNPROTECTED");
    telemetry_uint("sess", has_session ? 1U : 0U);
    telemetry_uint("fs", fail_safe_active() ? 1U : 0U);
    telemetry_uint("fs_count", fail_safes);
    telemetry_uint("acc", verdicts[SECOC_OK]);
    telemetry_uint("bad_tag", verdicts[SECOC_BAD_TAG]);
    telemetry_uint("stale", verdicts[SECOC_STALE]);
    telemetry_uint("far", verdicts[SECOC_TOO_FAR]);
    telemetry_uint("no_sess", verdicts[SECOC_NO_SESSION]);
    telemetry_uint("lost", lost);
    telemetry_uint("acted_bad", acted_on_bad);
    telemetry_uint("spd", fail_safe_speed());
    telemetry_uint("brk", fail_safe_brake() ? 1U : 0U);
    (void)telemetry_end();
}

void node_reset_counters(void)
{
    memset(verdicts, 0, sizeof verdicts);
    lost = 0;
    acted_on_bad = 0;
    fail_safes = 0;
}

bool node_set_rate(uint32_t frames_per_s)
{
    (void)frames_per_s;
    return false;
}

bool node_hold(uint32_t ms)
{
    (void)ms;
    return false;
}
