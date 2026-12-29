/* CAN FD link: sends frames, queues received frames from the interrupt, tracks bus health. */
#ifndef CAN_LINK_H
#define CAN_LINK_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define CAN_LINK_MAX_DATA    64U
#define CAN_LINK_MAX_RX_IDS  4U
#define CAN_LINK_RX_CAPACITY 32U /* Frames held between interrupt and main loop; a power of two. */

typedef enum {
    CAN_LINK_NORMAL,
    CAN_LINK_LOOPBACK /* Internal: nothing reaches the bus, the bus is ignored. */
} can_link_mode_t;

typedef struct {
    uint32_t id; /* 11-bit identifier */
    uint8_t len; /* 0-8, 12, 16, 20, 24, 32, 48 or 64 */
    uint8_t data[CAN_LINK_MAX_DATA];
    uint32_t received_at; /* Received frames: the time the port took in the interrupt */
} can_frame_t;

/* One slot of a ring for the short, frequent frames of one identifier. */
#define CAN_LINK_SHORT_DATA 16U
typedef struct {
    uint32_t received_at;
    uint32_t order; /* Private */
    uint8_t data[CAN_LINK_SHORT_DATA];
} can_short_frame_t;

/* Counters since can_link_init(). */
typedef struct {
    uint32_t tx_queued;   /* Frames accepted for transmission */
    uint32_t tx_full;     /* Frames refused because the transmit FIFO was full */
    uint32_t rx_frames;   /* Frames received, including those dropped by rx_overflow */
    uint32_t rx_overflow; /* Frames dropped because the main loop did not keep up */
    uint32_t rx_hw_lost;  /* Hardware FIFO overruns (interrupt served too late) */
    uint32_t bus_errors;  /* CAN protocol errors, ours or seen on the bus */
    uint32_t bus_off;     /* Times the controller went bus-off */
    uint32_t bus_time;    /* On the bus, sent and received frames, in units of 0.5 us; wraps */
    uint32_t last_error;  /* Latest error code: CAN_LINK_ERR_*, 0 if none so far */
    uint8_t tec;          /* Transmit error counter, now */
    uint8_t rec;          /* Receive error counter, now */
    uint8_t tdc;          /* Transmitter delay compensation value, in FDCAN clock periods */
} can_link_stats_t;

enum { /* Codes from the FDCAN protocol status register */
    CAN_LINK_ERR_STUFF = 1,
    CAN_LINK_ERR_FORM = 2,
    CAN_LINK_ERR_ACK = 3,
    CAN_LINK_ERR_BIT1 = 4,
    CAN_LINK_ERR_BIT0 = 5,
    CAN_LINK_ERR_CRC = 6,
    CAN_LINK_ERR_DATA_PHASE = 0x10 /* Added when the error was in the 2 Mbit/s data phase */
};

/* Starts the link. Only the identifiers in rx_ids are received. */
bool can_link_init(can_link_mode_t mode, const uint32_t *rx_ids, size_t rx_id_count);

/* Gives the 16-byte frames with this identifier a ring of their own, so that many of them can wait while
 * the main loop computes, and cannot push other frames out of the queue. Call it before can_link_init().
 * capacity is a power of two; slots must stay valid. can_link_receive() still returns all frames in the
 * order in which they arrived. */
bool can_link_use_ring(uint32_t id, can_short_frame_t *slots, uint32_t capacity);

/* Queues a CAN FD frame with bit-rate switching. False if the frame is invalid or the FIFO is full. */
bool can_link_send(const can_frame_t *frame);

/* Time a frame of len data bytes takes on the bus, in units of 0.5 us, with the gap to the next frame.
 * 500 kbit/s and 2 Mbit/s, 11-bit identifier. Without the stuff bits that depend on the content, so the
 * real frame is a little longer. */
uint32_t can_link_frame_time(uint8_t len);

/* True once every queued frame has been sent and acknowledged. */
bool can_link_tx_idle(void);

/* Takes the oldest received frame. False if there is none. */
bool can_link_receive(can_frame_t *frame);

/* True if can_link_receive() would find a frame. */
bool can_link_rx_waiting(void);

/* Reads the error state and recovers from bus-off. Call from the main loop, at least every 10 ms. */
void can_link_poll(void);

void can_link_get_stats(can_link_stats_t *stats);

/* Called by the port from the receive interrupt. */
void can_link_isr_received(uint32_t id, uint8_t dlc, const uint8_t *data, uint32_t received_at);
void can_link_isr_hw_lost(void);

#endif
