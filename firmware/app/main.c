/* SecureCAN PQ - entry point, shared by both nodes. The build links node_a.c or node_b.c. */
#include <stdint.h>

#include "board.h"
#include "can_link.h"
#include "node.h"
#include "telemetry.h"

#define BLINK_HALF_PERIOD_MS 500U
#define REPORT_PERIOD_MS     1000U

static void report(uint32_t now_ms)
{
    const link_test_rx_t *rx = node_rx();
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
    uint32_t next_report_ms;

    board_init();
    telemetry_init(NODE_NAME);
    telemetry_begin("boot");
    telemetry_str("msg", NODE_HELLO);
    telemetry_uint("can", node_init() ? 1U : 0U);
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
