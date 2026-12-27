/* can_link against a fake CAN controller. */
#include <string.h>

#include "can_link.h"
#include "can_link_port.h"
#include "check.h"

static struct {
    bool loopback;
    uint32_t ids[CAN_LINK_MAX_RX_IDS];
    size_t id_count;
    bool full;
    bool idle;
    uint32_t sent_id;
    uint8_t sent_dlc;
    can_port_status_t status;
    unsigned recoveries;
} fake;

bool can_port_start(bool loopback, const uint32_t *rx_ids, size_t rx_id_count)
{
    fake.loopback = loopback;
    fake.id_count = rx_id_count;
    memcpy(fake.ids, rx_ids, rx_id_count * sizeof rx_ids[0]);
    return true;
}

bool can_port_send(uint32_t id, uint8_t dlc, const uint8_t *data)
{
    (void)data;
    fake.sent_id = id;
    fake.sent_dlc = dlc;
    return !fake.full;
}

bool can_port_tx_idle(void)
{
    return fake.idle;
}

void can_port_read_status(can_port_status_t *status)
{
    *status = fake.status;
    fake.status.new_errors = 0; /* The hardware clears this count when it is read. */
}

void can_port_recover(void)
{
    fake.recoveries++;
}

static const uint32_t IDS[] = {0x100, 0x701};

static can_link_stats_t start(void)
{
    can_link_stats_t s;
    memset(&fake, 0, sizeof fake);
    CHECK(can_link_init(CAN_LINK_NORMAL, IDS, 2));
    can_link_get_stats(&s);
    return s;
}

static void test_init(void)
{
    static const uint32_t five[5] = {0};
    can_link_stats_t zero = {0};
    can_link_stats_t s = start();
    CHECK(memcmp(&s, &zero, sizeof s) == 0);
    CHECK(!fake.loopback && fake.id_count == 2 && fake.ids[1] == 0x701);
    CHECK(can_link_init(CAN_LINK_LOOPBACK, IDS, 1) && fake.loopback);
    CHECK(!can_link_init(CAN_LINK_NORMAL, five, 5));
}

/* Data length codes from ISO 11898-1. */
static void test_send(void)
{
    static const uint8_t len[16] = {0, 1, 2, 3, 4, 5, 6, 7, 8, 12, 16, 20, 24, 32, 48, 64};
    can_frame_t f = {.id = 0x7FF};
    can_link_stats_t s;

    start();
    CHECK(!can_link_tx_idle());
    fake.idle = true;
    CHECK(can_link_tx_idle());
    for (unsigned dlc = 0; dlc < 16; dlc++) {
        f.len = len[dlc];
        CHECK(can_link_send(&f) && fake.sent_dlc == dlc && fake.sent_id == 0x7FF);
    }
    f.len = 9;
    CHECK(!can_link_send(&f));
    f.len = 65;
    CHECK(!can_link_send(&f));
    f.len = 64;
    f.id = 0x800;
    CHECK(!can_link_send(&f));
    f.id = 0x100;
    fake.full = true;
    CHECK(!can_link_send(&f));
    can_link_get_stats(&s);
    CHECK(s.tx_queued == 16 && s.tx_full == 1);
}

/* Bits counted by hand from ISO 11898-1: 30 slow ones, then 1 + 4 + data + 27 or 32 fast ones. */
static void test_bus_time(void)
{
    can_frame_t f = {.id = 0x100, .len = 16};
    can_link_stats_t s;

    CHECK(can_link_frame_time(16) == 30U * 4U + 5U + 128U + 27U); /* 140 us */
    CHECK(can_link_frame_time(64) == 30U * 4U + 5U + 512U + 32U);
    CHECK(can_link_frame_time(20) == 30U * 4U + 5U + 160U + 32U);
    start();
    CHECK(can_link_send(&f));
    can_link_isr_received(0x701, 15, f.data, 0);
    can_link_get_stats(&s);
    CHECK(s.bus_time == can_link_frame_time(16) + can_link_frame_time(64));
    start();
    can_link_get_stats(&s);
    CHECK(s.bus_time == 0U);
}

/* A ring for 0x100: every frame once and in the order of arrival, whichever way it took. */
static void test_ring(void)
{
    static can_short_frame_t slots[8];
    uint8_t data[64] = {0};
    can_frame_t f;
    can_link_stats_t s;
    uint32_t in = 0;
    uint32_t out = 0;
    uint32_t pattern = 1;

    CHECK(!can_link_use_ring(0x100, slots, 0) && !can_link_use_ring(0x100, slots, 6));
    CHECK(can_link_use_ring(0x100, slots, 8));
    start();
    CHECK(!can_link_receive(&f) && !can_link_rx_waiting());
    for (uint32_t round = 0; round < 5000U; round++) {
        pattern = pattern * 1103515245U + 12345U; /* Which kind of frame, and how many to take */
        if (in - out < 8U) {
            uint32_t kind = (pattern >> 16) % 4U;
            memcpy(data, &in, sizeof in);
            data[4] = (uint8_t)(kind == 2U ? 64 : kind == 3U ? 20 : 16); /* The length sent */
            /* 0, 1: ring. 2: another identifier. 3: this one with another length goes to the queue. */
            can_link_isr_received(kind == 2U ? 0x700 : 0x100, kind == 3U ? 11 : kind == 2U ? 15 : 10, data,
                                  in * 3U);
            in++;
            CHECK(can_link_rx_waiting());
        }
        for (uint32_t take = (pattern >> 20) % 3U; take > 0U && out < in; take--) {
            CHECK(can_link_receive(&f));
            CHECK(memcmp(f.data, &out, sizeof out) == 0 && f.received_at == out * 3U);
            CHECK(f.len == f.data[4] && f.id == (f.len == 64 ? 0x700U : 0x100U));
            out++;
        }
    }
    while (out < in) {
        CHECK(can_link_receive(&f) && memcmp(f.data, &out, sizeof out) == 0);
        out++;
    }
    CHECK(!can_link_receive(&f) && !can_link_rx_waiting() && in > 2000U);
    can_link_get_stats(&s);
    CHECK(s.rx_frames == in && s.rx_overflow == 0U);

    /* A full ring drops the newest and counts them, and leaves the queue to the others. */
    for (uint8_t n = 0; n < 11U; n++) {
        data[0] = n;
        can_link_isr_received(0x100, 10, data, 0);
    }
    can_link_isr_received(0x700, 1, data, 0);
    can_link_get_stats(&s);
    CHECK(s.rx_overflow == 3U);
    for (uint8_t n = 0; n < 8U; n++) {
        CHECK(can_link_receive(&f) && f.id == 0x100 && f.data[0] == n);
    }
    CHECK(can_link_receive(&f) && f.id == 0x700);
    can_link_isr_received(0x100, 10, data, 0);
    start(); /* Starts empty again */
    CHECK(!can_link_receive(&f));
}

static void test_receive(void)
{
    uint8_t data[64];
    can_frame_t f;
    can_link_stats_t s;

    start();
    CHECK(!can_link_receive(&f));
    /* Many times round the ring, always in order and intact. */
    for (unsigned n = 0; n < 1000; n++) {
        memset(data, (int)(n & 0xFF), sizeof data);
        can_link_isr_received(n & 0x7FF, 15, data, n);
        can_link_isr_received(0x701, 9, data, 0);
        CHECK(can_link_receive(&f) && f.id == (n & 0x7FF) && f.len == 64);
        CHECK(f.received_at == n);
        CHECK(memcmp(f.data, data, 64) == 0);
        CHECK(can_link_receive(&f) && f.id == 0x701 && f.len == 12);
        CHECK(!can_link_receive(&f));
    }
    /* When full, the newest frames are dropped and counted; the queued ones survive. */
    for (unsigned n = 0; n < CAN_LINK_RX_CAPACITY + 3; n++) {
        data[0] = (uint8_t)n;
        can_link_isr_received(0x100, 1, data, 0);
    }
    for (unsigned n = 0; n < CAN_LINK_RX_CAPACITY; n++) {
        CHECK(can_link_receive(&f) && f.data[0] == n);
    }
    CHECK(!can_link_receive(&f));
    can_link_isr_hw_lost();
    can_link_get_stats(&s);
    CHECK(s.rx_frames == 2000 + CAN_LINK_RX_CAPACITY + 3 && s.rx_overflow == 3 && s.rx_hw_lost == 1);
}

static void test_errors(void)
{
    can_link_stats_t s;

    start();
    fake.status = (can_port_status_t){.new_errors = 200, .tec = 96, .rec = 5, .arb_error = 3, .tdc = 12};
    can_link_poll();
    fake.status.new_errors = 100;
    fake.status.arb_error = 7; /* Nothing new: the earlier code stays. */
    can_link_poll();
    can_link_poll();
    can_link_get_stats(&s);
    CHECK(s.bus_errors == 300 && s.tec == 96 && s.rec == 5 && s.tdc == 12);
    CHECK(s.last_error == CAN_LINK_ERR_ACK && s.bus_off == 0 && fake.recoveries == 0);

    fake.status.data_error = 6;
    can_link_poll();
    can_link_get_stats(&s);
    CHECK(s.last_error == (CAN_LINK_ERR_DATA_PHASE | CAN_LINK_ERR_CRC));

    /* One bus-off period counts once, however often it is polled. */
    fake.status.bus_off = true;
    can_link_poll();
    can_link_poll();
    CHECK(fake.recoveries == 2);
    fake.status.bus_off = false;
    can_link_poll();
    fake.status.bus_off = true;
    can_link_poll();
    can_link_get_stats(&s);
    CHECK(s.bus_off == 2);
}

int main(void)
{
    test_init();
    test_send();
    test_receive();
    test_ring();
    test_bus_time();
    test_errors();
    return 0;
}
