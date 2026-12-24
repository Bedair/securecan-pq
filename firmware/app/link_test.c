#include "link_test.h"

static uint8_t pattern(uint32_t counter, uint32_t position)
{
    return (uint8_t)((counter * 31U) ^ (counter >> 8) ^ (position * 167U));
}

void link_test_make(can_frame_t *frame, uint32_t id, uint32_t counter)
{
    frame->id = id;
    frame->len = CAN_LINK_MAX_DATA;
    for (uint32_t i = 0; i < 4U; i++) {
        frame->data[i] = (uint8_t)(counter >> (8U * i));
    }
    for (uint32_t i = 4; i < CAN_LINK_MAX_DATA; i++) {
        frame->data[i] = pattern(counter, i);
    }
}

bool link_test_check(link_test_rx_t *rx, const can_frame_t *frame)
{
    uint32_t counter = 0;

    if (frame->len != CAN_LINK_MAX_DATA) {
        rx->bad++;
        return false;
    }
    for (uint32_t i = 0; i < 4U; i++) {
        counter |= (uint32_t)frame->data[i] << (8U * i);
    }
    for (uint32_t i = 4; i < CAN_LINK_MAX_DATA; i++) {
        if (frame->data[i] != pattern(counter, i)) {
            rx->bad++;
            return false;
        }
    }

    rx->good++;
    if (!rx->synced) {
        rx->synced = true;
    } else if (counter > rx->next) {
        rx->lost += counter - rx->next;
    } else if (counter < rx->next) {
        if (counter != 0U) {
            rx->repeats++;
            return true;
        }
        rx->restarts++;
    }
    rx->next = counter + 1U;
    return true;
}
