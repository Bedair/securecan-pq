/* One node's behaviour. node_a.c and node_b.c both implement this; the build links one of them. */
#ifndef NODE_H
#define NODE_H

#include <stdbool.h>
#include <stdint.h>

#include "link_test.h"

extern const char NODE_NAME[];
extern const char NODE_HELLO[];

bool node_init(void);
void node_poll(uint32_t now_ms);

/* What this node has received, for the once-per-second report. */
const link_test_rx_t *node_rx(void);

#endif
