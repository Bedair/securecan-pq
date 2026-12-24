/* Node A, phase 2: sends a numbered frame every 20 ms and checks the echoes from node B. */
#include "node.h"

#define SEND_PERIOD_MS 20U

const char NODE_NAME[] = "A";
const char NODE_HELLO[] = "hello A";

static uint32_t next_counter;
static uint32_t next_send_ms;
static link_test_rx_t rx = {.synced = true}; /* The first echo must be number 0. */

bool node_init(void)
{
    static const uint32_t ids[] = {LINK_TEST_ID_ECHO};
    return can_link_init(CAN_LINK_NORMAL, ids, 1U);
}

void node_poll(uint32_t now_ms)
{
    can_frame_t frame;

    while (can_link_receive(&frame)) {
        (void)link_test_check(&rx, &frame);
    }
    if ((int32_t)(now_ms - next_send_ms) >= 0) {
        next_send_ms += SEND_PERIOD_MS;
        link_test_make(&frame, LINK_TEST_ID_PING, next_counter);
        if (can_link_send(&frame)) {
            next_counter++;
        }
    }
}

const link_test_rx_t *node_rx(void)
{
    return &rx;
}
