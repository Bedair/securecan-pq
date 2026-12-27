/* What differs between the nodes. node_a.c and node_b.c both define it; the build links one.
 * Main loop only. */
#ifndef NODE_H
#define NODE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "can_link.h"
#include "handshake.h"
#include "isotp.h"

#define SPEED_CMD_RATE      50U   /* Frames per second */
#define SPEED_MAX           1000U /* Per mille */
#define SPEED_FLAG_BRAKE    0x01U

typedef struct {
    char name[2];       /* "A" or "B" */
    bool initiator;     /* Starts the handshake */
    uint32_t hs_tx_id;  /* All ISO-TP frames this node sends */
    uint32_t rx_ids[2]; /* The first one: all ISO-TP frames of the peer */
    size_t rx_id_count;
} node_t;

extern const node_t NODE;

/* Once, before anything else here. */
bool node_init(void);

/* A new session was confirmed, or NULL: there is none any more. */
void node_set_session(const hs_t *hs);

/* A frame that does not belong to the handshake. */
void node_receive(const can_frame_t *frame);

/* Returns true to ask for a rekey. */
bool node_poll(const hs_t *hs, isotp_t *tp);

/* The brake is pressed; on node B, as the last valid frame said, not longer ago than the fail-safe allows. Only then
 * may a firmware update restart a node. */
bool node_standstill(void);

#ifdef SECURECAN_BENCH
/* Test builds of node A only: holds the brake pedal down without a hand on the button. */
void node_bench_brake(bool on);
#endif

/* The MODE command. False if there is no such mode. */
bool node_set_mode(const char *name);

/* Counters, every 250 ms. */
void node_report(void);
void node_reset_counters(void);

/* For measurements, node A only; false on node B.
 * Rate: SPEED_CMD frames per second, 0 = as many as the bus takes.
 * Hold: send no application frames for that long. */
bool node_set_rate(uint32_t frames_per_s);
bool node_hold(uint32_t ms);

#endif
