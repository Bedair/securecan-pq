/* Node B, phase 2: checks the frames from node A and echoes each one unchanged. */
#include "node.h"

const char NODE_NAME[] = "B";
const char NODE_HELLO[] = "hello B";

static link_test_rx_t rx; /* Joins at whatever number arrives first. */

bool node_init(void)
{
    static const uint32_t ids[] = {LINK_TEST_ID_PING};
    return can_link_init(CAN_LINK_NORMAL, ids, 1U);
}

void node_poll(uint32_t now_ms)
{
    can_frame_t frame;

    (void)now_ms;
    while (can_link_receive(&frame)) {
        if (link_test_check(&rx, &frame)) {
            frame.id = LINK_TEST_ID_ECHO;
            (void)can_link_send(&frame);
        }
    }
}

const link_test_rx_t *node_rx(void)
{
    return &rx;
}
