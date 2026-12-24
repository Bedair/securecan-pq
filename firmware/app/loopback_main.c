/* Bring-up program: FDCAN internal loopback on one board, no wiring. Nothing reaches the bus.
 *
 * Passes if every frame comes back intact, every frame length works, a foreign identifier is
 * filtered out and the controller reports no error. Then blinks slowly (pass) or fast (fail). */
#include <stdbool.h>
#include <string.h>

#include "board.h"
#include "can_link.h"
#include "link_test.h"
#include "telemetry.h"

#define FRAME_COUNT 5000U
#define TIMEOUT_MS  10U

static bool wait_for_frame(can_frame_t *frame)
{
    uint32_t start = board_millis();

    do {
        if (can_link_receive(frame)) {
            return true;
        }
        can_link_poll();
        telemetry_poll();
    } while (board_millis() - start < TIMEOUT_MS);
    return false;
}

static uint32_t check_lengths(void)
{
    static const uint8_t lengths[] = {0, 1, 2, 3, 4, 5, 6, 7, 8, 12, 16, 20, 24, 32, 48, 64};
    uint32_t passed = 0;

    for (uint32_t i = 0; i < sizeof lengths; i++) {
        can_frame_t sent;
        can_frame_t got;

        link_test_make(&sent, LINK_TEST_ID_PING, i + 1U);
        sent.len = lengths[i];
        if (can_link_send(&sent) && wait_for_frame(&got) && got.id == sent.id &&
            got.len == sent.len && memcmp(got.data, sent.data, sent.len) == 0) {
            passed++;
        }
    }
    return passed;
}

static bool foreign_id_is_filtered(void)
{
    can_frame_t frame;

    link_test_make(&frame, LINK_TEST_ID_PING + 1U, 0U);
    return can_link_send(&frame) && !wait_for_frame(&frame);
}

static bool run(void)
{
    static const uint32_t ids[] = {LINK_TEST_ID_PING};
    link_test_rx_t rx = {.synced = true};
    uint32_t cycles_min = UINT32_MAX;
    uint32_t cycles_max = 0;
    can_link_stats_t can;

    bool started = can_link_init(CAN_LINK_LOOPBACK, ids, 1U);
    uint32_t lengths_ok = check_lengths();
    bool filtered = foreign_id_is_filtered();

    for (uint32_t n = 0; n < FRAME_COUNT; n++) {
        can_frame_t frame;

        link_test_make(&frame, LINK_TEST_ID_PING, n);
        uint32_t start = board_cycles();
        if (can_link_send(&frame) && wait_for_frame(&frame)) {
            uint32_t cycles = board_cycles() - start;
            cycles_min = cycles < cycles_min ? cycles : cycles_min;
            cycles_max = cycles > cycles_max ? cycles : cycles_max;
            (void)link_test_check(&rx, &frame);
        }
    }

    can_link_poll();
    can_link_get_stats(&can);
    bool pass = started && lengths_ok == 16U && filtered && rx.good == FRAME_COUNT &&
                rx.bad == 0U && rx.lost == 0U && rx.repeats == 0U && can.bus_errors == 0U &&
                can.rx_overflow == 0U && can.rx_hw_lost == 0U && can.bus_off == 0U;

    telemetry_begin("loopback");
    telemetry_uint("lengths", lengths_ok);
    telemetry_uint("filter", filtered ? 1U : 0U);
    telemetry_uint("sent", FRAME_COUNT);
    telemetry_uint("recv", rx.good);
    telemetry_uint("lost", rx.lost);
    telemetry_uint("bad", rx.bad);
    telemetry_uint("err", can.bus_errors);
    telemetry_uint("last", can.last_error);
    telemetry_uint("ovf", can.rx_overflow);
    telemetry_uint("hwlost", can.rx_hw_lost);
    telemetry_uint("cyc_min", cycles_min);
    telemetry_uint("cyc_max", cycles_max);
    telemetry_uint("pass", pass ? 1U : 0U);
    (void)telemetry_end();
    return pass;
}

int main(void)
{
    board_init();
    telemetry_init("L");
    bool pass = run();
    for (;;) {
        telemetry_poll();
        board_blink(pass ? 500U : 100U);
    }
}
