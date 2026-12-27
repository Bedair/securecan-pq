/* ISO-TP (ISO 15765-2) over CAN FD: messages of up to 2838 bytes in 64-byte frames.
 *
 * Normal addressing: this node sends all its frames, data and flow control, on tx_id and receives
 * all of the peer's on rx_id. One message can be sent and one received at the same time.
 *
 * Main loop only. For every received frame call isotp_handle_frame(), and call isotp_poll() as
 * often as possible: each call sends at most one frame. Times are a free-running microsecond clock.
 *
 * As in the standard, the sender learns that all frames have left, not that the peer has the whole
 * message: a frame lost after the last flow control is noticed by the receiver only. */
#ifndef ISOTP_H
#define ISOTP_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "can_link.h"

#define ISOTP_MAX_MESSAGE 2838U /* A key certificate (lib/rotate) */

/* Time limits of the standard. */
#define ISOTP_N_AS_US 1000000U /* Until a frame has left (also N_Ar, for flow control) */
#define ISOTP_N_BS_US 1000000U /* Until flow control arrives */
#define ISOTP_N_CR_US 1000000U /* Until the next consecutive frame arrives */

/* If a message starts while the previous one has not been taken, the peer is asked to wait. */
#define ISOTP_WAIT_PERIOD_US 200000U /* Between two requests; well below N_BS */
#define ISOTP_MAX_WAITS      10U     /* In a row, sent or accepted (N_WFTmax) */

typedef enum {
    ISOTP_IDLE,         /* Nothing sent since start-up or reset */
    ISOTP_BUSY,
    ISOTP_DONE,         /* All frames have left */
    ISOTP_TIMEOUT_A,    /* A frame could not be sent: bus off, no peer, or FIFO blocked */
    ISOTP_TIMEOUT_BS,   /* No flow control */
    ISOTP_TIMEOUT_CR,   /* No consecutive frame */
    ISOTP_WRONG_SN,     /* Sequence number not the next one: a frame was lost or swapped */
    ISOTP_WRONG_LENGTH, /* Consecutive frame of the wrong length */
    ISOTP_INVALID_FS,   /* Unknown flow control status */
    ISOTP_OVERFLOW,     /* The message is longer than the receiver accepts */
    ISOTP_TOO_MANY_WAITS,
    ISOTP_INTERRUPTED   /* The peer started a new message before finishing the last one */
} isotp_status_t;

typedef struct {
    /* As can_link_send() and can_link_tx_idle(). */
    bool (*send)(const can_frame_t *frame);
    bool (*tx_idle)(void);
    uint32_t tx_id;
    uint32_t rx_id;
    uint8_t block_size; /* Frames the peer may send per flow control; 0 = all */
    uint8_t st_min;     /* Least time between them: 0-0x7F ms, 0xF1-0xF9 = 100-900 us */
} isotp_config_t;

typedef struct {
    uint32_t frames_sent;
    uint32_t frames_received;
    uint32_t rx_errors;       /* Receptions given up, or messages refused */
    isotp_status_t rx_status; /* Reason of the latest one; ISOTP_IDLE if none */
} isotp_stats_t;

typedef struct { /* Private */
    isotp_config_t config;
    isotp_stats_t stats;

    /* The one frame handed to the controller that has not left yet. */
    enum {
        FLIGHT_NONE,
        FLIGHT_DATA,
        FLIGHT_FLOW,
        FLIGHT_OLD /* Of a transfer that has ended: no time limit depends on it */
    } in_flight;
    uint32_t flight_since;

    struct {
        enum { TX_IDLE, TX_FIRST, TX_WAIT_FLOW, TX_CONSECUTIVE, TX_LAST } state;
        isotp_status_t status;
        uint32_t since;    /* Start of the running time limit */
        uint32_t gap_from; /* When the previous consecutive frame left */
        uint32_t gap_us;
        uint32_t len;
        uint32_t offset;
        uint8_t sn;
        uint8_t block_left; /* 0 = no limit */
        uint8_t waits;
        uint8_t data[ISOTP_MAX_MESSAGE];
    } tx;

    struct {
        enum { RX_IDLE, RX_RECEIVING, RX_READY } state; /* RX_READY: waits to be taken */
        enum { FLOW_NONE = -1, FLOW_CONTINUE = 0, FLOW_WAIT = 1, FLOW_OVERFLOW = 2 } flow_due;
        uint32_t flow_since;
        uint32_t since;
        uint32_t len;
        uint32_t offset;
        uint8_t sn;
        uint8_t block_left;
        uint8_t data[ISOTP_MAX_MESSAGE];
        bool held; /* A first frame that arrived while the previous message was not taken */
        uint8_t held_waits;
        uint32_t held_since;
        can_frame_t held_frame;
    } rx;
} isotp_t;

void isotp_init(isotp_t *tp, const isotp_config_t *config);

/* Changes what this node asks of the peer, from the next message on. */
void isotp_set_flow(isotp_t *tp, uint8_t block_size, uint8_t st_min);

/* Starts sending a copy of msg. False if len is 0 or too long, or a message is being sent. */
bool isotp_send(isotp_t *tp, const void *msg, size_t len, uint32_t now_us);

/* State of the latest message sent. */
isotp_status_t isotp_tx_status(const isotp_t *tp);

/* The received message, or NULL. It stays valid until isotp_release(). */
const uint8_t *isotp_received(const isotp_t *tp, size_t *len);
void isotp_release(isotp_t *tp, uint32_t now_us);

/* Give up the message being sent; or both directions, and forget a received message. A frame
 * already handed to the controller still leaves. */
void isotp_abort_send(isotp_t *tp);
void isotp_reset(isotp_t *tp);

/* Returns false if the frame is not for this channel. */
bool isotp_handle_frame(isotp_t *tp, const can_frame_t *frame, uint32_t now_us);
void isotp_poll(isotp_t *tp, uint32_t now_us);

void isotp_get_stats(const isotp_t *tp, isotp_stats_t *stats);

#endif
