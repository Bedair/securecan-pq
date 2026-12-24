/* What differs between the nodes. node_a.c and node_b.c both define it; the build links one. */
#ifndef NODE_H
#define NODE_H

#include <stdbool.h>
#include <stdint.h>

typedef struct {
    char name[2];      /* "A" or "B" */
    bool initiator;    /* Starts the handshake */
    uint32_t hs_tx_id; /* All ISO-TP frames this node sends */
    uint32_t hs_rx_id; /* All ISO-TP frames of the peer */
} node_t;

extern const node_t NODE;

#endif
