/* Phase 2 link test between the two boards, one source for both roles. tools/link_test.py runs it.
 * Node A sends a numbered frame every 20 ms, node B checks each one and echoes it unchanged. */
#include <stdint.h>

#include "board.h"
#include "can_link.h"
#include "link_test.h"
#include "telemetry.h"

#define BLINK_HALF_PERIOD_MS 500U
#define REPORT_PERIOD_MS     1000U

#if defined(NODE_ROLE_A)
#define NAME  "A"
#define TX_ID LINK_TEST_ID_PING
#define RX_ID LINK_TEST_ID_ECHO
#define SEND_PERIOD_MS 20U

static uint32_t next_counter;
static uint32_t next_send_ms;
static link_test_rx_t node_rx = {.synced = true}; /* The first echo must be number 0. */

static void node_poll(uint32_t now_ms)
{
    can_frame_t frame;

    while (can_link_receive(&frame)) {
        (void)link_test_check(&node_rx, &frame);
    }
    if ((int32_t)(now_ms - next_send_ms) >= 0) {
        next_send_ms += SEND_PERIOD_MS;
        link_test_make(&frame, TX_ID, next_counter);
        if (can_link_send(&frame)) {
            next_counter++;
        }
    }
}
#elif defined(NODE_ROLE_B)
#define NAME  "B"
#define TX_ID LINK_TEST_ID_ECHO
#define RX_ID LINK_TEST_ID_PING

static link_test_rx_t node_rx; /* Joins at whatever number arrives first. */

static void node_poll(uint32_t now_ms)
{
    can_frame_t frame;

    (void)now_ms;
    while (can_link_receive(&frame)) {
        if (link_test_check(&node_rx, &frame)) {
            frame.id = TX_ID;
            (void)can_link_send(&frame);
        }
    }
}
#else
#error "Define NODE_ROLE_A or NODE_ROLE_B"
#endif

static void report(uint32_t now_ms)
{
    const link_test_rx_t *rx = &node_rx;
    can_link_stats_t can;

    can_link_get_stats(&can);
    telemetry_begin("link");
    telemetry_uint("ms", now_ms);
    telemetry_uint("sent", can.tx_queued);
    telemetry_uint("recv", rx->good);
    telemetry_uint("lost", rx->lost);
    telemetry_uint("bad", rx->bad);
    telemetry_uint("rep", rx->repeats);
    telemetry_uint("restart", rx->restarts);
    telemetry_uint("full", can.tx_full);
    telemetry_uint("ovf", can.rx_overflow);
    telemetry_uint("hwlost", can.rx_hw_lost);
    telemetry_uint("err", can.bus_errors);
    telemetry_uint("last", can.last_error);
    telemetry_uint("tec", can.tec);
    telemetry_uint("rec", can.rec);
    telemetry_uint("boff", can.bus_off);
    telemetry_uint("tdc", can.tdc);
    telemetry_uint("drop", telemetry_dropped());
    (void)telemetry_end();
}

int main(void)
{
    static const uint32_t rx_ids[] = {RX_ID};
    uint32_t next_report_ms;

    board_init();
    telemetry_init(NAME);
    telemetry_begin("boot");
    telemetry_str("msg", "hello " NAME);
    telemetry_uint("can", can_link_init(CAN_LINK_NORMAL, rx_ids, 1U) ? 1U : 0U);
    (void)telemetry_end();

    next_report_ms = board_millis() + REPORT_PERIOD_MS;
    for (;;) {
        uint32_t now_ms = board_millis();

        node_poll(now_ms);
        can_link_poll();
        if ((int32_t)(now_ms - next_report_ms) >= 0) {
            next_report_ms += REPORT_PERIOD_MS;
            report(now_ms);
        }
        telemetry_poll();
        board_blink(BLINK_HALF_PERIOD_MS);
    }
}
