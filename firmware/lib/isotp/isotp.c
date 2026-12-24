#include "isotp.h"

#include <string.h>

/* The upper half of byte 0 is the frame type. */
#define PCI_SINGLE      0x0U
#define PCI_FIRST       0x1U
#define PCI_CONSECUTIVE 0x2U
#define PCI_FLOW        0x3U

#define FRAME_LEN      CAN_LINK_MAX_DATA
#define SHORT_SINGLE   7U                /* Longest single frame with a 1-byte header */
#define MAX_SINGLE     (FRAME_LEN - 2U)
#define FIRST_DATA     (FRAME_LEN - 2U)
#define CONSEC_DATA    (FRAME_LEN - 1U)
#define PADDING        0xCCU             /* Recommended by the standard */

_Static_assert(ISOTP_MAX_MESSAGE <= 4095U, "longer messages need the long first frame");

/* The shortest CAN FD frame that holds n bytes; short frames are filled up to 8. */
static uint8_t frame_len(uint32_t n)
{
    static const uint8_t lengths[] = {8, 12, 16, 20, 24, 32, 48, 64};
    size_t i = 0;

    while (lengths[i] < n) {
        i++;
    }
    return lengths[i];
}

static uint32_t min_u32(uint32_t a, uint32_t b)
{
    return a < b ? a : b;
}

static uint32_t st_min_us(uint8_t st_min)
{
    if (st_min <= 0x7FU) {
        return st_min * 1000U;
    }
    if (st_min >= 0xF1U && st_min <= 0xF9U) {
        return (st_min - 0xF0U) * 100U;
    }
    return 127000U; /* Reserved values mean the longest time */
}

/* --- Sending --- */

static bool transmit(isotp_t *tp, const uint8_t *header, uint32_t header_len, const uint8_t *data,
                     uint32_t data_len)
{
    can_frame_t frame = {.id = tp->config.tx_id, .len = frame_len(header_len + data_len)};

    memset(frame.data, PADDING, sizeof frame.data);
    memcpy(frame.data, header, header_len);
    if (data_len > 0U) {
        memcpy(frame.data + header_len, data, data_len);
    }
    if (!tp->config.send(&frame)) {
        return false;
    }
    tp->stats.frames_sent++;
    return true;
}

static void end_send(isotp_t *tp, isotp_status_t status)
{
    tp->tx.state = TX_IDLE;
    tp->tx.status = status;
    if (tp->in_flight == FLIGHT_DATA) {
        tp->in_flight = FLIGHT_OLD;
    }
}

/* Sends the next data frame. Only changes the state if the controller took it. */
static bool send_data_frame(isotp_t *tp, uint32_t now_us)
{
    uint32_t left = tp->tx.len - tp->tx.offset;
    const uint8_t *data = tp->tx.data + tp->tx.offset;
    uint8_t header[2];
    uint32_t n;

    if (tp->tx.state == TX_CONSECUTIVE) {
        n = min_u32(left, CONSEC_DATA);
        header[0] = (uint8_t)((PCI_CONSECUTIVE << 4) | tp->tx.sn);
        if (!transmit(tp, header, 1U, data, n)) {
            return false;
        }
        tp->tx.sn = (tp->tx.sn + 1U) & 0xFU;
        if (n == left) {
            tp->tx.state = TX_LAST;
        } else if (tp->tx.block_left > 0U && --tp->tx.block_left == 0U) {
            tp->tx.state = TX_WAIT_FLOW;
        }
    } else if (tp->tx.len <= MAX_SINGLE) {
        bool is_short = tp->tx.len <= SHORT_SINGLE;

        n = tp->tx.len;
        header[0] = is_short ? (uint8_t)n : 0U;
        header[1] = (uint8_t)n;
        if (!transmit(tp, header, is_short ? 1U : 2U, data, n)) {
            return false;
        }
        tp->tx.state = TX_LAST;
    } else {
        n = FIRST_DATA;
        header[0] = (uint8_t)((PCI_FIRST << 4) | (tp->tx.len >> 8));
        header[1] = (uint8_t)tp->tx.len;
        if (!transmit(tp, header, 2U, data, n)) {
            return false;
        }
        tp->tx.state = TX_WAIT_FLOW;
        tp->tx.sn = 1;
    }
    tp->tx.offset += n;
    tp->tx.since = now_us;
    return true;
}

static void handle_flow(isotp_t *tp, const can_frame_t *frame, uint32_t now_us)
{
    if (tp->tx.state != TX_WAIT_FLOW || frame->len < 3U) {
        return; /* Unexpected flow control is ignored */
    }
    switch (frame->data[0] & 0xFU) {
        case FLOW_CONTINUE:
            tp->tx.state = TX_CONSECUTIVE;
            tp->tx.block_left = frame->data[1];
            tp->tx.gap_us = st_min_us(frame->data[2]);
            tp->tx.gap_from = now_us - tp->tx.gap_us; /* No gap before the first frame of a block */
            tp->tx.since = now_us;
            tp->tx.waits = 0;
            break;
        case FLOW_WAIT:
            tp->tx.since = now_us;
            if (++tp->tx.waits > ISOTP_MAX_WAITS) {
                end_send(tp, ISOTP_TOO_MANY_WAITS);
            }
            break;
        case FLOW_OVERFLOW:
            end_send(tp, ISOTP_OVERFLOW);
            break;
        default:
            end_send(tp, ISOTP_INVALID_FS);
            break;
    }
}

/* --- Receiving --- */

static void request_flow(isotp_t *tp, int flow, uint32_t now_us)
{
    if (tp->in_flight == FLIGHT_FLOW) {
        tp->in_flight = FLIGHT_OLD;
    }
    tp->rx.flow_due = flow;
    tp->rx.flow_since = now_us;
}

static void count_rx_error(isotp_t *tp, isotp_status_t reason)
{
    tp->stats.rx_errors++;
    tp->stats.rx_status = reason;
}

static void end_receive(isotp_t *tp, isotp_status_t reason)
{
    count_rx_error(tp, reason);
    tp->rx.state = RX_IDLE;
    tp->rx.flow_due = FLOW_NONE;
}

static void start_receive(isotp_t *tp, const can_frame_t *frame, uint32_t len, uint32_t now_us)
{
    memcpy(tp->rx.data, frame->data + 2, FIRST_DATA);
    tp->rx.len = len;
    tp->rx.offset = FIRST_DATA;
    tp->rx.sn = 1;
    tp->rx.block_left = tp->config.block_size;
    tp->rx.state = RX_RECEIVING;
    tp->rx.since = now_us;
    request_flow(tp, FLOW_CONTINUE, now_us);
}

static uint32_t first_frame_len(const can_frame_t *frame)
{
    return ((frame->data[0] & 0xFU) << 8) | frame->data[1];
}

/* A new message ends an unfinished one. */
static void interrupt_receive(isotp_t *tp)
{
    if (tp->rx.state == RX_RECEIVING) {
        end_receive(tp, ISOTP_INTERRUPTED);
    }
    if (tp->rx.held) {
        tp->rx.held = false;
        tp->rx.flow_due = FLOW_NONE;
        count_rx_error(tp, ISOTP_INTERRUPTED);
    }
}

static void handle_single(isotp_t *tp, const can_frame_t *frame)
{
    uint32_t len = frame->data[0] & 0xFU;
    uint32_t header_len = 1;

    if (frame->len > 8U) {
        if (len != 0U) {
            return;
        }
        len = frame->data[1];
        header_len = 2;
        if (len <= SHORT_SINGLE || len > MAX_SINGLE || frame->len != frame_len(len + 2U)) {
            return;
        }
    } else if (len == 0U || len > SHORT_SINGLE || len + 1U > frame->len) {
        return; /* Malformed single frames are ignored */
    }
    interrupt_receive(tp);
    if (tp->rx.state == RX_READY) {
        count_rx_error(tp, ISOTP_OVERFLOW); /* A single frame has no flow control: it is lost */
        return;
    }
    memcpy(tp->rx.data, frame->data + header_len, len);
    tp->rx.len = len;
    tp->rx.state = RX_READY;
}

static void handle_first(isotp_t *tp, const can_frame_t *frame, uint32_t now_us)
{
    uint32_t len = first_frame_len(frame);

    /* len 0 announces the long format, for more than 4095 bytes. */
    if (frame->len != FRAME_LEN || (len != 0U && len <= MAX_SINGLE)) {
        return;
    }
    interrupt_receive(tp);
    if (len == 0U || len > ISOTP_MAX_MESSAGE) {
        count_rx_error(tp, ISOTP_OVERFLOW);
        request_flow(tp, FLOW_OVERFLOW, now_us);
    } else if (tp->rx.state == RX_READY) {
        tp->rx.held = true;
        tp->rx.held_frame = *frame;
        tp->rx.held_waits = 1;
        tp->rx.held_since = now_us;
        request_flow(tp, FLOW_WAIT, now_us);
    } else {
        start_receive(tp, frame, len, now_us);
    }
}

static void handle_consecutive(isotp_t *tp, const can_frame_t *frame, uint32_t now_us)
{
    uint32_t n;

    if (tp->rx.state != RX_RECEIVING) {
        return;
    }
    n = min_u32(tp->rx.len - tp->rx.offset, CONSEC_DATA);
    if ((frame->data[0] & 0xFU) != tp->rx.sn) {
        end_receive(tp, ISOTP_WRONG_SN);
        return;
    }
    if (frame->len != frame_len(n + 1U)) {
        end_receive(tp, ISOTP_WRONG_LENGTH);
        return;
    }
    memcpy(tp->rx.data + tp->rx.offset, frame->data + 1, n);
    tp->rx.offset += n;
    tp->rx.sn = (tp->rx.sn + 1U) & 0xFU;
    tp->rx.since = now_us;
    if (tp->rx.offset == tp->rx.len) {
        tp->rx.state = RX_READY;
    } else if (tp->rx.block_left > 0U && --tp->rx.block_left == 0U) {
        tp->rx.block_left = tp->config.block_size;
        request_flow(tp, FLOW_CONTINUE, now_us);
    }
}

/* --- Time limits and the transmitter shared by both directions --- */

static void check_flight(isotp_t *tp, uint32_t now_us)
{
    if (tp->in_flight == FLIGHT_NONE || !tp->config.tx_idle()) {
        return;
    }
    if (tp->in_flight == FLIGHT_DATA) {
        /* The next time limit runs from the moment the frame has left. */
        tp->tx.since = now_us;
        tp->tx.gap_from = now_us;
        if (tp->tx.state == TX_LAST) {
            end_send(tp, ISOTP_DONE);
        }
    } else if (tp->in_flight == FLIGHT_FLOW && tp->rx.state == RX_RECEIVING) {
        tp->rx.since = now_us;
    }
    tp->in_flight = FLIGHT_NONE;
}

static void check_send_limits(isotp_t *tp, uint32_t now_us)
{
    if (tp->tx.state == TX_IDLE) {
        return;
    }
    if (tp->in_flight == FLIGHT_DATA) {
        if (now_us - tp->flight_since > ISOTP_N_AS_US) {
            end_send(tp, ISOTP_TIMEOUT_A);
        }
    } else if (tp->tx.state == TX_WAIT_FLOW) {
        if (now_us - tp->tx.since > ISOTP_N_BS_US) {
            end_send(tp, ISOTP_TIMEOUT_BS);
        }
    } else if (now_us - tp->tx.since > ISOTP_N_AS_US) { /* The controller takes no frame */
        end_send(tp, ISOTP_TIMEOUT_A);
    }
}

static void check_receive_limits(isotp_t *tp, uint32_t now_us)
{
    if (tp->rx.flow_due != FLOW_NONE) {
        if (now_us - tp->rx.flow_since > ISOTP_N_AS_US) {
            if (tp->rx.state == RX_RECEIVING) {
                end_receive(tp, ISOTP_TIMEOUT_A);
            }
            tp->rx.flow_due = FLOW_NONE;
            tp->rx.held = false;
        }
        return;
    }
    if (tp->rx.held && now_us - tp->rx.held_since >= ISOTP_WAIT_PERIOD_US) {
        if (tp->rx.held_waits >= ISOTP_MAX_WAITS) {
            tp->rx.held = false; /* The sender runs into its own time limit */
            count_rx_error(tp, ISOTP_TOO_MANY_WAITS);
        } else {
            tp->rx.held_waits++;
            tp->rx.held_since = now_us;
            request_flow(tp, FLOW_WAIT, now_us);
        }
    }
    if (tp->rx.state == RX_RECEIVING) {
        bool own_frame_stuck = tp->in_flight == FLIGHT_FLOW;
        uint32_t since = own_frame_stuck ? tp->flight_since : tp->rx.since;

        if (now_us - since > (own_frame_stuck ? ISOTP_N_AS_US : ISOTP_N_CR_US)) {
            end_receive(tp, own_frame_stuck ? ISOTP_TIMEOUT_A : ISOTP_TIMEOUT_CR);
        }
    }
}

/* --- Interface --- */

void isotp_init(isotp_t *tp, const isotp_config_t *config)
{
    memset(tp, 0, sizeof *tp);
    tp->config = *config;
    tp->rx.flow_due = FLOW_NONE;
}

void isotp_set_flow(isotp_t *tp, uint8_t block_size, uint8_t st_min)
{
    tp->config.block_size = block_size;
    tp->config.st_min = st_min;
}

bool isotp_send(isotp_t *tp, const void *msg, size_t len, uint32_t now_us)
{
    if (tp->tx.state != TX_IDLE || len == 0U || len > ISOTP_MAX_MESSAGE) {
        return false;
    }
    memcpy(tp->tx.data, msg, len);
    tp->tx.len = (uint32_t)len;
    tp->tx.offset = 0;
    tp->tx.waits = 0;
    tp->tx.gap_us = 0;
    tp->tx.since = now_us;
    tp->tx.state = TX_FIRST;
    tp->tx.status = ISOTP_BUSY;
    return true;
}

isotp_status_t isotp_tx_status(const isotp_t *tp)
{
    return tp->tx.status;
}

const uint8_t *isotp_received(const isotp_t *tp, size_t *len)
{
    if (tp->rx.state != RX_READY) {
        return NULL;
    }
    *len = tp->rx.len;
    return tp->rx.data;
}

void isotp_release(isotp_t *tp, uint32_t now_us)
{
    if (tp->rx.state != RX_READY) {
        return;
    }
    tp->rx.state = RX_IDLE;
    if (tp->rx.held) {
        tp->rx.held = false;
        start_receive(tp, &tp->rx.held_frame, first_frame_len(&tp->rx.held_frame), now_us);
    }
}

void isotp_abort_send(isotp_t *tp)
{
    end_send(tp, ISOTP_IDLE);
}

void isotp_reset(isotp_t *tp)
{
    isotp_abort_send(tp);
    tp->rx.state = RX_IDLE;
    tp->rx.flow_due = FLOW_NONE;
    tp->rx.held = false;
}

bool isotp_handle_frame(isotp_t *tp, const can_frame_t *frame, uint32_t now_us)
{
    if (frame->id != tp->config.rx_id) {
        return false;
    }
    tp->stats.frames_received++;
    if (frame->len == 0U) {
        return true;
    }
    check_flight(tp, now_us);
    switch (frame->data[0] >> 4) {
        case PCI_SINGLE:
            handle_single(tp, frame);
            break;
        case PCI_FIRST:
            handle_first(tp, frame, now_us);
            break;
        case PCI_CONSECUTIVE:
            handle_consecutive(tp, frame, now_us);
            break;
        case PCI_FLOW:
            handle_flow(tp, frame, now_us);
            break;
        default:
            break; /* Unknown types are ignored */
    }
    return true;
}

void isotp_poll(isotp_t *tp, uint32_t now_us)
{
    check_flight(tp, now_us);
    check_send_limits(tp, now_us);
    check_receive_limits(tp, now_us);

    /* Hand over one frame at a time, so that every time limit starts when a frame has really left
     * and at most one outdated frame can be waiting when a dead bus comes back. */
    if (tp->in_flight != FLIGHT_NONE || !tp->config.tx_idle()) {
        return;
    }
    if (tp->rx.flow_due != FLOW_NONE) {
        const uint8_t flow[3] = {(uint8_t)((PCI_FLOW << 4) | (uint32_t)tp->rx.flow_due),
                                 tp->config.block_size, tp->config.st_min};

        if (transmit(tp, flow, sizeof flow, NULL, 0U)) {
            tp->rx.flow_due = FLOW_NONE;
            tp->in_flight = FLIGHT_FLOW;
            tp->flight_since = now_us;
        }
    } else if (tp->tx.state == TX_FIRST ||
               (tp->tx.state == TX_CONSECUTIVE && now_us - tp->tx.gap_from >= tp->tx.gap_us)) {
        if (send_data_frame(tp, now_us)) {
            tp->in_flight = FLIGHT_DATA;
            tp->flight_since = now_us;
        }
    }
}

void isotp_get_stats(const isotp_t *tp, isotp_stats_t *stats)
{
    *stats = tp->stats;
}
