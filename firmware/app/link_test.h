/* Phase 2 link test: numbered 64-byte frames and the checks both nodes run on them.
 * No hardware access, so it is also tested on the host. */
#ifndef LINK_TEST_H
#define LINK_TEST_H

#include <stdbool.h>
#include <stdint.h>

#include "can_link.h"

#define LINK_TEST_ID_PING 0x100U /* Node A -> node B */
#define LINK_TEST_ID_ECHO 0x101U /* Node B -> node A */

/* What one node has received, judged by the numbers in the frames. */
typedef struct {
    bool synced;      /* False: take the first number received as the start */
    uint32_t next;    /* Number expected next */
    uint32_t good;    /* Intact frames */
    uint32_t bad;     /* Wrong length or damaged content */
    uint32_t lost;    /* Numbers skipped */
    uint32_t repeats; /* Numbers already seen */
    uint32_t restarts; /* Times the sender started again from zero */
} link_test_rx_t;

/* Counter in bytes 0-3 (little-endian); every other byte depends on the counter and its position. */
void link_test_make(can_frame_t *frame, uint32_t id, uint32_t counter);

/* Checks one frame and updates rx. Returns false if it is damaged. */
bool link_test_check(link_test_rx_t *rx, const can_frame_t *frame);

#endif
