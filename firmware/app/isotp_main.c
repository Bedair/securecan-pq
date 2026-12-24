/* ISO-TP test between the two boards, one source for both roles. tools/isotp_test.py runs it.
 *
 *   Phase 1: 1000 messages of 1121 bytes from A to B.
 *   Phase 2: the same from B to A.
 *   Phase 3: 200 in both directions at once, with flow control after every 4 frames and a
 *            minimum gap of 200 us.
 *
 * The receiver compares every byte. Node B must be running before node A starts. */
#include <string.h>

#include "board.h"
#include "can_link.h"
#include "isotp.h"
#include "metrics.h"
#include "telemetry.h"

#if defined(NODE_ROLE_A)
#define NAME  "A"
#define TX_ID 0x700U
#define RX_ID 0x701U
#define SELF  0U
#elif defined(NODE_ROLE_B)
#define NAME  "B"
#define TX_ID 0x701U
#define RX_ID 0x700U
#define SELF  1U
#else
#error "Define NODE_ROLE_A or NODE_ROLE_B"
#endif

#define MAX_COUNT  1000U
#define TIMEOUT_MS 20000U /* Without progress; node B waits this long for node A to start */

typedef struct {
    uint32_t count[2]; /* Messages sent by A and by B */
    uint8_t block_size;
    uint8_t st_min;
} phase_t;

static const phase_t PHASES[] = {
    {{MAX_COUNT, 0}, 0, 0},
    {{0, MAX_COUNT}, 0, 0},
    {{200, 200}, 4, 0xF2},
};

#define PHASE_COUNT (sizeof PHASES / sizeof PHASES[0])

typedef struct {
    uint32_t sent;
    uint32_t failed;
    uint32_t received;
    uint32_t bad;
    isotp_stats_t stats; /* Of this phase only */
    uint32_t cycles[MAX_COUNT]; /* From isotp_send() until the last frame has left */
} result_t;

static isotp_t tp;
static result_t results[PHASE_COUNT];
static bool all_passed = true;

/* The content depends on sender, phase, message number and position, so a byte from another
 * message, another position or the other direction does not match. */
static void make_message(uint8_t *msg, uint32_t sender, uint32_t phase, uint32_t number)
{
    uint32_t x = 0x9E3779B9U ^ (sender << 28) ^ (phase << 24) ^ number;

    for (size_t i = 0; i < ISOTP_MAX_MESSAGE; i++) {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        msg[i] = (uint8_t)(x >> 11);
    }
}

static void service(void)
{
    static uint32_t last_can_poll;
    can_frame_t frame;
    size_t len;

    /* A complete message is taken before the next frame is looked at. */
    while (isotp_received(&tp, &len) == NULL && can_link_receive(&frame)) {
        (void)isotp_handle_frame(&tp, &frame, board_micros());
    }
    isotp_poll(&tp, board_micros());
    if (board_millis() != last_can_poll) {
        last_can_poll = board_millis();
        can_link_poll();
    }
}

static void send_line(void)
{
    (void)telemetry_end();
    telemetry_poll();
}

static void run_phase(uint32_t phase)
{
    static uint8_t outgoing[ISOTP_MAX_MESSAGE];
    static uint8_t expected[ISOTP_MAX_MESSAGE];
    const phase_t *p = &PHASES[phase];
    const uint32_t to_send = p->count[SELF];
    const uint32_t to_receive = p->count[1U - SELF];
    result_t *r = &results[phase];
    uint32_t send_start = 0;
    bool sending = false;
    uint32_t progress_ms = board_millis();
    isotp_stats_t before;

    isotp_set_flow(&tp, p->block_size, p->st_min);
    isotp_get_stats(&tp, &before);
    if (to_receive > 0U) {
        make_message(expected, 1U - SELF, phase, 0);
    }
    while ((r->sent + r->failed < to_send || r->received + r->bad < to_receive) &&
           board_millis() - progress_ms < TIMEOUT_MS) {
        const uint8_t *msg;
        size_t len;

        if (!sending && r->sent + r->failed < to_send) {
            make_message(outgoing, SELF, phase, r->sent + r->failed);
            send_start = board_cycles();
            sending = isotp_send(&tp, outgoing, sizeof outgoing, board_micros());
        }
        service();
        if (sending && isotp_tx_status(&tp) != ISOTP_BUSY) {
            if (isotp_tx_status(&tp) == ISOTP_DONE) {
                r->cycles[r->sent++] = board_cycles() - send_start;
            } else {
                r->failed++;
            }
            sending = false;
            progress_ms = board_millis();
        }
        msg = isotp_received(&tp, &len);
        if (msg != NULL) {
            if (len == sizeof expected && memcmp(msg, expected, sizeof expected) == 0) {
                r->received++;
            } else {
                r->bad++;
            }
            isotp_release(&tp, board_micros());
            if (r->received + r->bad < to_receive) {
                make_message(expected, 1U - SELF, phase, r->received + r->bad);
            }
            progress_ms = board_millis();
        }
    }
    isotp_get_stats(&tp, &r->stats);
    r->stats.rx_errors -= before.rx_errors;
    r->stats.frames_sent -= before.frames_sent;
    r->stats.frames_received -= before.frames_received;
    all_passed = all_passed && r->sent == to_send && r->received == to_receive && r->failed == 0U &&
                 r->bad == 0U && r->stats.rx_errors == 0U;
}

static void report_phase(uint32_t phase)
{
    result_t *r = &results[phase];

    telemetry_begin("isotp");
    telemetry_uint("phase", phase + 1U);
    telemetry_uint("sent", r->sent);
    telemetry_uint("failed", r->failed);
    telemetry_uint("recv", r->received);
    telemetry_uint("bad", r->bad);
    telemetry_uint("rxerr", r->stats.rx_errors);
    telemetry_uint("fsent", r->stats.frames_sent);
    telemetry_uint("frecv", r->stats.frames_received);
    if (r->sent > 0U) {
        metrics_summary_t s = metrics_summarise(r->cycles, r->sent);

        telemetry_uint("median", s.median);
        telemetry_uint("min", s.min);
        telemetry_uint("max", s.max);
    }
    send_line();
}

int main(void)
{
    static const uint32_t rx_ids[] = {RX_ID};
    static const isotp_config_t config = {
        .send = can_link_send, .tx_idle = can_link_tx_idle, .tx_id = TX_ID, .rx_id = RX_ID};
    can_link_stats_t can;

    board_init();
    telemetry_init(NAME);
    isotp_init(&tp, &config);
    telemetry_begin("start");
    telemetry_uint("can", can_link_init(CAN_LINK_NORMAL, rx_ids, 1U) ? 1U : 0U);
    telemetry_uint("hz", board_core_hz());
    send_line();

    for (uint32_t i = 0; i < PHASE_COUNT; i++) {
        run_phase(i);
    }
    can_link_poll();
    can_link_get_stats(&can);
    all_passed = all_passed && can.bus_errors == 0U && can.bus_off == 0U && can.rx_overflow == 0U &&
                 can.rx_hw_lost == 0U && can.tx_full == 0U;
    /* Only now: sorting the samples would delay the answer to the peer's next message. */
    for (uint32_t i = 0; i < PHASE_COUNT; i++) {
        report_phase(i);
    }
    telemetry_begin("end");
    telemetry_uint("err", can.bus_errors);
    telemetry_uint("last", can.last_error);
    telemetry_uint("tec", can.tec);
    telemetry_uint("rec", can.rec);
    telemetry_uint("boff", can.bus_off);
    telemetry_uint("full", can.tx_full);
    telemetry_uint("ovf", can.rx_overflow);
    telemetry_uint("hwlost", can.rx_hw_lost);
    telemetry_uint("drop", telemetry_dropped());
    telemetry_uint("pass", all_passed ? 1U : 0U);
    (void)telemetry_end();
    for (;;) {
        service();
        telemetry_poll();
        board_blink(all_passed ? 500U : 100U);
    }
}
