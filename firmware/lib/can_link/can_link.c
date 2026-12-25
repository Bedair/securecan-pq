#include "can_link.h"

#include <stdatomic.h>
#include <string.h>

#include "can_link_port.h"

#define RX_MASK (CAN_LINK_RX_CAPACITY - 1U)
_Static_assert((CAN_LINK_RX_CAPACITY & RX_MASK) == 0U, "capacity must be a power of two");

static const uint8_t DLC_TO_LEN[16] = {0, 1, 2, 3, 4, 5, 6, 7, 8, 12, 16, 20, 24, 32, 48, 64};

/* One producer (the interrupt moves head), one consumer (the main loop moves tail). */
static can_frame_t rx_queue[CAN_LINK_RX_CAPACITY];
static atomic_uint rx_head;
static atomic_uint rx_tail;

/* Written by the interrupt. */
static atomic_uint rx_frames;
static atomic_uint rx_overflow;
static atomic_uint rx_hw_lost;
static atomic_uint rx_bus_time;

/* Written by the main loop only; the interrupt-side fields stay zero in here. */
static can_link_stats_t main_stats;
static bool was_bus_off;

static bool len_to_dlc(uint8_t len, uint8_t *dlc)
{
    for (uint8_t i = 0; i < sizeof DLC_TO_LEN; i++) {
        if (DLC_TO_LEN[i] == len) {
            *dlc = i;
            return true;
        }
    }
    return false;
}

bool can_link_init(can_link_mode_t mode, const uint32_t *rx_ids, size_t rx_id_count)
{
    if (rx_id_count > CAN_LINK_MAX_RX_IDS) {
        return false;
    }
    memset(&main_stats, 0, sizeof main_stats);
    was_bus_off = false;
    atomic_store(&rx_head, 0U);
    atomic_store(&rx_tail, 0U);
    atomic_store(&rx_frames, 0U);
    atomic_store(&rx_overflow, 0U);
    atomic_store(&rx_hw_lost, 0U);
    atomic_store(&rx_bus_time, 0U);
    return can_port_start(mode == CAN_LINK_LOOPBACK, rx_ids, rx_id_count);
}

uint32_t can_link_frame_time(uint8_t len)
{
    /* At 500 kbit/s: start, identifier and control bits up to the rate switch (17); CRC delimiter,
     * acknowledge (2), end of frame (7), gap (3). At 2 Mbit/s: ESI, length (4), data, and the CRC with
     * its stuff count and fixed stuff bits (27, or 32 above 16 bytes). */
    uint32_t slow_bits = 17U + 13U;
    uint32_t fast_bits = 5U + 8U * len + (len <= 16U ? 27U : 32U);

    return 4U * slow_bits + fast_bits;
}

bool can_link_send(const can_frame_t *frame)
{
    uint8_t dlc;

    if (frame->id > 0x7FFU || !len_to_dlc(frame->len, &dlc)) {
        return false;
    }
    if (!can_port_send(frame->id, dlc, frame->data)) {
        main_stats.tx_full++;
        return false;
    }
    main_stats.tx_queued++;
    main_stats.bus_time += can_link_frame_time(frame->len);
    return true;
}

bool can_link_tx_idle(void)
{
    return can_port_tx_idle();
}

bool can_link_receive(can_frame_t *frame)
{
    unsigned tail = atomic_load_explicit(&rx_tail, memory_order_relaxed);

    if (tail == atomic_load_explicit(&rx_head, memory_order_acquire)) {
        return false;
    }
    *frame = rx_queue[tail & RX_MASK];
    atomic_store_explicit(&rx_tail, tail + 1U, memory_order_release);
    return true;
}

void can_link_poll(void)
{
    can_port_status_t s;

    can_port_read_status(&s);
    main_stats.bus_errors += s.new_errors;
    main_stats.tec = s.tec;
    main_stats.rec = s.rec;
    main_stats.tdc = s.tdc;
    if (s.arb_error >= CAN_LINK_ERR_STUFF && s.arb_error <= CAN_LINK_ERR_CRC) {
        main_stats.last_error = s.arb_error;
    }
    if (s.data_error >= CAN_LINK_ERR_STUFF && s.data_error <= CAN_LINK_ERR_CRC) {
        main_stats.last_error = (uint32_t)CAN_LINK_ERR_DATA_PHASE | s.data_error;
    }
    if (s.bus_off) {
        if (!was_bus_off) {
            main_stats.bus_off++;
        }
        can_port_recover();
    }
    was_bus_off = s.bus_off;
}

void can_link_get_stats(can_link_stats_t *stats)
{
    *stats = main_stats;
    stats->rx_frames = atomic_load(&rx_frames);
    stats->rx_overflow = atomic_load(&rx_overflow);
    stats->rx_hw_lost = atomic_load(&rx_hw_lost);
    stats->bus_time += atomic_load(&rx_bus_time);
}

void can_link_isr_received(uint32_t id, uint8_t dlc, const uint8_t *data, uint32_t received_at)
{
    unsigned head = atomic_load_explicit(&rx_head, memory_order_relaxed);

    atomic_fetch_add(&rx_frames, 1U);
    atomic_fetch_add(&rx_bus_time, can_link_frame_time(DLC_TO_LEN[dlc & 0xFU]));
    if (head - atomic_load_explicit(&rx_tail, memory_order_acquire) >= CAN_LINK_RX_CAPACITY) {
        atomic_fetch_add(&rx_overflow, 1U);
        return;
    }
    can_frame_t *slot = &rx_queue[head & RX_MASK];
    slot->id = id;
    slot->len = DLC_TO_LEN[dlc & 0xFU];
    memcpy(slot->data, data, slot->len);
    slot->received_at = received_at;
    atomic_store_explicit(&rx_head, head + 1U, memory_order_release);
}

void can_link_isr_hw_lost(void)
{
    atomic_fetch_add(&rx_hw_lost, 1U);
}
