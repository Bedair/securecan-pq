/* Two ISO-TP nodes on a simulated CAN bus: one frame at a time, lower identifier first. */
#include <string.h>

#include "check.h"
#include "isotp.h"

#define STEP_US  10U
#define FRAME_US 350U
#define FULL     ISOTP_MAX_MESSAGE
#define FRAMES   (1U + FULL / 63U) /* First frame: 62 bytes, then up to 63 each */

enum { A, B };

typedef struct {
    isotp_t tp;
    can_frame_t queued;
    bool pending;  /* Handed to the controller, not sent yet */
    bool detached; /* No connection to the bus: frames never leave */
    uint32_t data_frames;
    uint32_t flow_frames;
} node_t;

static node_t node[2];
static uint32_t now;
static int sending; /* Node whose frame is on the bus, or -1 */
static uint32_t bus_free_at;
static uint32_t last_consecutive_at;
static uint32_t least_gap;

/* Called for each frame when it has left; returns false to lose it. May change the frame. */
static bool (*disturb)(int from, can_frame_t *frame);

static bool send_from(int n, const can_frame_t *frame)
{
    if (node[n].pending) {
        return false;
    }
    CHECK(frame->id == (n == A ? 0x700U : 0x701U)); /* Each node uses only its own identifier */
    node[n].queued = *frame;
    node[n].pending = true;
    return true;
}
static bool send_a(const can_frame_t *frame) { return send_from(A, frame); }
static bool send_b(const can_frame_t *frame) { return send_from(B, frame); }
static bool idle_a(void) { return !node[A].pending; }
static bool idle_b(void) { return !node[B].pending; }

static void init(uint8_t block_size, uint8_t st_min)
{
    memset(node, 0, sizeof node);
    const isotp_config_t a = {send_a, idle_a, 0x700, 0x701, block_size, st_min};
    const isotp_config_t b = {send_b, idle_b, 0x701, 0x700, block_size, st_min};
    isotp_init(&node[A].tp, &a);
    isotp_init(&node[B].tp, &b);
    disturb = NULL;
    sending = -1;
    least_gap = UINT32_MAX;
    last_consecutive_at = 0;
    now = UINT32_MAX - 3000U; /* The clock wraps during every test */
}

static void deliver(int from)
{
    can_frame_t frame = node[from].queued;
    uint8_t type = frame.data[0] >> 4;

    node[from].pending = false;
    if (type == 3U) {
        node[from].flow_frames++;
    } else {
        node[from].data_frames++;
    }
    if (type == 2U) {
        uint32_t gap = now - FRAME_US - last_consecutive_at;
        if ((frame.data[0] & 0xFU) != 1U && gap < least_gap) {
            least_gap = gap;
        }
        last_consecutive_at = now;
    }
    if (disturb == NULL || disturb(from, &frame)) {
        CHECK(isotp_handle_frame(&node[1 - from].tp, &frame, now));
    }
}

static void run(uint32_t us)
{
    for (uint32_t t = 0; t < us; t += STEP_US) {
        now += STEP_US;
        if (sending >= 0 && now == bus_free_at) {
            int from = sending;
            sending = -1;
            deliver(from);
        }
        isotp_poll(&node[A].tp, now);
        isotp_poll(&node[B].tp, now);
        for (int n = A; sending < 0 && n <= B; n++) { /* A has the lower identifier */
            if (node[n].pending && !node[n].detached) {
                sending = n;
                bus_free_at = now + FRAME_US;
            }
        }
    }
}

static uint8_t message[2][FULL + 1U];

static void start(int from, size_t len, uint8_t seed)
{
    for (size_t i = 0; i < len; i++) {
        message[from][i] = (uint8_t)(seed + i * 7U + (i >> 8));
    }
    CHECK(isotp_send(&node[from].tp, message[from], len, now));
    CHECK(isotp_tx_status(&node[from].tp) == ISOTP_BUSY);
}

static bool arrived(int from, size_t len)
{
    size_t got = 0;
    const uint8_t *data = isotp_received(&node[1 - from].tp, &got);

    return data != NULL && got == len && memcmp(data, message[from], len) == 0;
}

static void expect_success(int from, size_t len)
{
    CHECK(isotp_tx_status(&node[from].tp) == ISOTP_DONE);
    CHECK(arrived(from, len));
    isotp_release(&node[1 - from].tp, now);
}

static isotp_stats_t stats(int n)
{
    isotp_stats_t s;
    isotp_get_stats(&node[n].tp, &s);
    return s;
}

/* The link must work again after any failure, without a reset. */
static void expect_recovered(void)
{
    disturb = NULL;
    isotp_release(&node[A].tp, now);
    isotp_release(&node[B].tp, now);
    start(A, FULL, 77);
    start(B, FULL, 78);
    run(100000);
    expect_success(A, FULL);
    expect_success(B, FULL);
}

static void test_all_lengths(void)
{
    init(0, 0);
    for (size_t len = 1; len <= FULL; len++) {
        start(len % 2U == 0U ? A : B, len, (uint8_t)len);
        run(45000);
        expect_success(len % 2U == 0U ? A : B, len);
    }
    CHECK(stats(A).rx_errors == 0U && stats(B).rx_errors == 0U);
    CHECK(!isotp_send(&node[A].tp, message[A], FULL + 1U, now));
    CHECK(!isotp_send(&node[A].tp, message[A], 0, now));
}

/* docs/spec.md: a full message is 19 frames, the first with 62 bytes. */
static void test_full_transfer(void)
{
    init(0, 0);
    start(A, FULL, 1);
    CHECK(!isotp_send(&node[A].tp, message[A], 1, now)); /* One at a time */
    run(45000);
    expect_success(A, FULL);
    CHECK(node[A].data_frames == FRAMES && node[B].flow_frames == 1U);
    CHECK(stats(A).frames_sent == FRAMES && stats(A).frames_received == 1U);
    CHECK(stats(B).frames_sent == 1U && stats(B).frames_received == FRAMES);
}

/* The bytes on the bus, from ISO 15765-2. */
static void test_frame_format(void)
{
    init(8, 0xF3);
    start(A, 5, 1);
    isotp_poll(&node[A].tp, now);
    CHECK(node[A].queued.len == 8U && node[A].queued.data[0] == 0x05U);
    CHECK(node[A].queued.data[6] == 0xCCU);
    run(1000);
    expect_success(A, 5);
    start(A, 20, 1);
    isotp_poll(&node[A].tp, now);
    CHECK(node[A].queued.len == 24U && node[A].queued.data[0] == 0U && node[A].queued.data[1] == 20U);
    run(1000);
    expect_success(A, 20);
    start(A, FULL, 1);
    isotp_poll(&node[A].tp, now);
    CHECK(node[A].queued.len == 64U && node[A].queued.data[0] == 0x1BU);
    CHECK(node[A].queued.data[1] == 0x16U); /* 0xB16 = 2838 */
    run(400);
    CHECK(node[B].queued.len == 8U && node[B].queued.data[0] == 0x30U);
    CHECK(node[B].queued.data[1] == 8U && node[B].queued.data[2] == 0xF3U);
    run(400);
    CHECK(node[A].queued.data[0] == 0x21U);
    run(60000);
    expect_success(A, FULL);
}

static void test_block_size_and_gap(void)
{
    init(4, 0);
    start(A, FULL, 2);
    run(60000);
    expect_success(A, FULL);
    CHECK(node[B].flow_frames == (FRAMES - 1U + 3U) / 4U); /* Consecutive frames in blocks of 4 */

    init(0, 5); /* 5 ms */
    start(A, FULL, 3);
    run((FRAMES - 3U) * 5000U); /* One gap less than there are */
    CHECK(isotp_tx_status(&node[A].tp) == ISOTP_BUSY);
    run(40000);
    expect_success(A, FULL);
    CHECK(least_gap >= 5000U && least_gap < 5100U);

    init(0, 0xF2); /* 200 us */
    start(A, FULL, 4);
    run(40000);
    expect_success(A, FULL);
    CHECK(least_gap >= 200U && least_gap < 300U);

    init(0, 0x80); /* Reserved: treated as 127 ms */
    start(A, 150, 5);
    run(200000);
    expect_success(A, 150);
    CHECK(least_gap >= 127000U);
}

static void test_both_directions(void)
{
    for (uint8_t block_size = 0; block_size < 6U; block_size++) {
        init(block_size, 0);
        start(A, FULL, 5);
        start(B, FULL, 6);
        run(90000);
        expect_success(A, FULL);
        expect_success(B, FULL);
        CHECK(stats(A).rx_errors == 0U && stats(B).rx_errors == 0U);
    }
}

/* --- Disturbed transfers --- */

static uint32_t target; /* Number of the frame to disturb, counted from A, from 1 */
static can_frame_t swapped;

static bool lose(int from, can_frame_t *frame)
{
    (void)frame;
    return !(from == A && node[A].data_frames == target);
}

static void test_lost_frames(void)
{
    for (target = 1; target <= FRAMES; target++) {
        init(0, 0);
        disturb = lose;
        start(A, FULL, 7);
        run(3000000);
        CHECK(!arrived(A, FULL));
        if (target == 1U) {
            CHECK(isotp_tx_status(&node[A].tp) == ISOTP_TIMEOUT_BS);
            CHECK(stats(B).rx_errors == 0U); /* B never heard of it */
        } else {
            CHECK(isotp_tx_status(&node[A].tp) == ISOTP_DONE); /* A cannot know */
            CHECK(stats(B).rx_errors == 1U);
            CHECK(stats(B).rx_status == (target == FRAMES ? ISOTP_TIMEOUT_CR : ISOTP_WRONG_SN));
        }
        expect_recovered();
    }
    /* With blocks, the sender does notice: no more flow control comes. */
    target = 3;
    init(4, 0);
    disturb = lose;
    start(A, FULL, 8);
    run(1100000);
    CHECK(isotp_tx_status(&node[A].tp) == ISOTP_TIMEOUT_BS);
    CHECK(stats(B).rx_status == ISOTP_WRONG_SN);
    expect_recovered();
}

static bool swap(int from, can_frame_t *frame)
{
    if (from == A && node[A].data_frames == target) {
        swapped = *frame;
        return false;
    }
    if (from == A && node[A].data_frames == target + 1U) {
        CHECK(isotp_handle_frame(&node[B].tp, frame, now));
        *frame = swapped;
    }
    return true;
}

static bool duplicate(int from, can_frame_t *frame)
{
    if (from == A && node[A].data_frames == target) {
        CHECK(isotp_handle_frame(&node[B].tp, frame, now));
    }
    return true;
}

static bool shorten(int from, can_frame_t *frame)
{
    if (from == A && node[A].data_frames == target) {
        frame->len = 32;
    }
    return true;
}

static void test_wrong_order_and_length(void)
{
    static const struct {
        bool (*how)(int from, can_frame_t *frame);
        isotp_status_t reason;
    } cases[] = {{swap, ISOTP_WRONG_SN}, {duplicate, ISOTP_WRONG_SN}, {shorten, ISOTP_WRONG_LENGTH}};

    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        for (target = 2; target < FRAMES; target++) {
            init(0, 0);
            disturb = cases[i].how;
            start(A, FULL, 9);
            run(45000);
            CHECK(!arrived(A, FULL));
            CHECK(stats(B).rx_errors == 1U && stats(B).rx_status == cases[i].reason);
            expect_recovered();
        }
    }
}

static bool lose_flow(int from, can_frame_t *frame)
{
    (void)from;
    return frame->data[0] >> 4 != 3U;
}

static bool bad_flow(int from, can_frame_t *frame)
{
    (void)from;
    if (frame->data[0] >> 4 == 3U) {
        frame->data[0] = 0x35;
    }
    return true;
}

static void test_flow_faults(void)
{
    init(0, 0);
    disturb = lose_flow;
    start(A, FULL, 10);
    run(990000);
    CHECK(isotp_tx_status(&node[A].tp) == ISOTP_BUSY && stats(B).rx_errors == 0U);
    run(45000);
    CHECK(isotp_tx_status(&node[A].tp) == ISOTP_TIMEOUT_BS);
    CHECK(stats(B).rx_status == ISOTP_TIMEOUT_CR);
    expect_recovered();

    init(0, 0);
    disturb = bad_flow;
    start(A, FULL, 11);
    run(5000);
    CHECK(isotp_tx_status(&node[A].tp) == ISOTP_INVALID_FS);
    expect_recovered();
}

static void test_wait(void)
{
    /* B has not taken the first message when the second starts: A waits, then goes on. */
    init(0, 0);
    start(A, FULL, 12);
    run(45000);
    CHECK(arrived(A, FULL));
    start(A, FULL, 13);
    run(1500000); /* Longer than N_Bs: the repeated requests keep the transfer alive */
    CHECK(isotp_tx_status(&node[A].tp) == ISOTP_BUSY);
    CHECK(node[B].flow_frames == 1U + 8U);
    isotp_release(&node[B].tp, now);
    run(45000);
    expect_success(A, FULL);

    /* B never takes it: both sides give up. */
    start(A, FULL, 14);
    run(45000);
    start(A, FULL, 15);
    run(3200000);
    CHECK(isotp_tx_status(&node[A].tp) == ISOTP_TIMEOUT_BS);
    CHECK(stats(B).rx_status == ISOTP_TOO_MANY_WAITS);
    expect_recovered();

    /* A peer that asks for more waiting than allowed. */
    const can_frame_t wait = {.id = 0x701, .len = 8, .data = {0x31, 0, 0}};
    init(0, 0);
    disturb = lose_flow;
    start(A, FULL, 16);
    run(1000);
    for (uint32_t i = 0; i < ISOTP_MAX_WAITS; i++) {
        run(500000);
        CHECK(isotp_handle_frame(&node[A].tp, &wait, now));
        CHECK(isotp_tx_status(&node[A].tp) == ISOTP_BUSY);
    }
    CHECK(isotp_handle_frame(&node[A].tp, &wait, now));
    CHECK(isotp_tx_status(&node[A].tp) == ISOTP_TOO_MANY_WAITS);
    expect_recovered();
}

static void test_dead_bus(void)
{
    /* A cannot send at all. */
    init(0, 0);
    node[A].detached = true;
    start(A, FULL, 17);
    run(990000);
    CHECK(isotp_tx_status(&node[A].tp) == ISOTP_BUSY);
    run(45000);
    CHECK(isotp_tx_status(&node[A].tp) == ISOTP_TIMEOUT_A);
    /* The next attempt gets its own full time limit, though the old frame is still stuck. */
    start(A, FULL, 18);
    run(990000);
    CHECK(isotp_tx_status(&node[A].tp) == ISOTP_BUSY);
    node[A].detached = false; /* The old first frame leaves, then the new message */
    run(60000);
    expect_success(A, FULL);
    CHECK(stats(B).rx_status == ISOTP_INTERRUPTED);
    expect_recovered();

    /* A is cut off in the middle; B gives up after N_Cr. */
    init(0, 0);
    start(A, FULL, 19);
    run(3000);
    node[A].detached = true;
    run(1100000);
    CHECK(isotp_tx_status(&node[A].tp) == ISOTP_TIMEOUT_A);
    CHECK(stats(B).rx_status == ISOTP_TIMEOUT_CR);
    node[A].detached = false;
    expect_recovered();

    /* B hears A but cannot answer. */
    init(0, 0);
    node[B].detached = true;
    start(A, FULL, 20);
    run(1100000);
    CHECK(isotp_tx_status(&node[A].tp) == ISOTP_TIMEOUT_BS);
    CHECK(stats(B).rx_status == ISOTP_TIMEOUT_A);
    node[B].detached = false;
    run(10000);
    expect_recovered();
}

static void inject(const can_frame_t *frame)
{
    CHECK(isotp_handle_frame(&node[B].tp, frame, now));
    run(1000);
}

static void test_foreign_and_malformed(void)
{
    static const can_frame_t ignored[] = {
        {.id = 0x700, .len = 0},
        {.id = 0x700, .len = 8, .data = {0x00}},        /* Single frame, length 0 */
        {.id = 0x700, .len = 8, .data = {0x08}},        /* Single frame, 8 bytes in 8 */
        {.id = 0x700, .len = 4, .data = {0x05}},        /* Longer than the frame */
        {.id = 0x700, .len = 64, .data = {0x00, 63}},   /* Longer than the frame */
        {.id = 0x700, .len = 64, .data = {0x00, 7}},    /* Belongs in the short format */
        {.id = 0x700, .len = 64, .data = {0x00, 20}},   /* Frame longer than needed */
        {.id = 0x700, .len = 64, .data = {0x05, 0}},    /* Short format in a long frame */
        {.id = 0x700, .len = 64, .data = {0x10, 62}},   /* Fits a single frame */
        {.id = 0x700, .len = 8, .data = {0x14, 0x61}},  /* First frame not full */
        {.id = 0x700, .len = 64, .data = {0x21}},       /* No message under way */
        {.id = 0x700, .len = 8, .data = {0x30, 0, 0}},  /* Flow control nobody waits for */
        {.id = 0x700, .len = 64, .data = {0x40}},       /* Unknown types */
        {.id = 0x700, .len = 64, .data = {0xFF}},
    };
    static const can_frame_t foreign = {.id = 0x701, .len = 8, .data = {0x01, 1}};
    static const can_frame_t too_long[] = {
        {.id = 0x700, .len = 64, .data = {0x1B, 0x17}},          /* 2839 bytes */
        {.id = 0x700, .len = 64, .data = {0x1F, 0xFF}},          /* 4095 */
        {.id = 0x700, .len = 64, .data = {0x10, 0x00, 0, 1}},    /* Long format */
    };
    size_t len;

    init(0, 0);
    CHECK(!isotp_handle_frame(&node[B].tp, &foreign, now));
    CHECK(stats(B).frames_received == 0U);
    for (size_t i = 0; i < sizeof ignored / sizeof ignored[0]; i++) {
        inject(&ignored[i]);
        CHECK(isotp_received(&node[B].tp, &len) == NULL && stats(B).rx_errors == 0U);
        CHECK(node[B].flow_frames == 0U);
    }
    for (uint32_t i = 0; i < 3U; i++) {
        inject(&too_long[i]);
        CHECK(isotp_received(&node[B].tp, &len) == NULL && stats(B).rx_errors == i + 1U);
        CHECK(node[B].flow_frames == i + 1U && node[B].queued.data[0] == 0x32U);
    }
    expect_recovered();

    /* The sender gives up when it is told that the message is too long. */
    const can_frame_t overflow = {.id = 0x701, .len = 8, .data = {0x32, 0, 0}};
    init(0, 0);
    disturb = lose_flow;
    start(A, FULL, 21);
    run(1000);
    CHECK(isotp_handle_frame(&node[A].tp, &overflow, now));
    CHECK(isotp_tx_status(&node[A].tp) == ISOTP_OVERFLOW);
    expect_recovered();
}

static void test_interrupted_and_reset(void)
{
    static const can_frame_t single = {.id = 0x700, .len = 8, .data = {0x02, 0xAB, 0xCD}};
    size_t len;

    /* A gives up and starts again: B drops the old message and gets the new one whole. */
    init(0, 0);
    start(A, FULL, 22);
    run(3000);
    isotp_abort_send(&node[A].tp);
    CHECK(isotp_tx_status(&node[A].tp) == ISOTP_IDLE);
    start(A, FULL, 23);
    run(45000);
    expect_success(A, FULL);
    CHECK(stats(B).rx_errors == 1U && stats(B).rx_status == ISOTP_INTERRUPTED);

    /* A single frame does the same. */
    start(A, FULL, 24);
    run(3000);
    isotp_abort_send(&node[A].tp);
    inject(&single);
    const uint8_t *data = isotp_received(&node[B].tp, &len);
    CHECK(data != NULL && len == 2U && data[0] == 0xABU && data[1] == 0xCDU);

    /* A second one is lost, not written over the first. */
    can_frame_t second = single;
    second.data[1] = 0xEE;
    inject(&second);
    CHECK(data[0] == 0xABU && stats(B).rx_status == ISOTP_OVERFLOW);

    /* Reset in the middle of both directions. */
    init(0, 0);
    start(A, FULL, 25);
    start(B, FULL, 26);
    run(5000);
    isotp_reset(&node[A].tp);
    isotp_reset(&node[B].tp);
    run(5000);
    CHECK(isotp_tx_status(&node[A].tp) == ISOTP_IDLE);
    CHECK(isotp_received(&node[A].tp, &len) == NULL && isotp_received(&node[B].tp, &len) == NULL);
    expect_recovered();
}

int main(void)
{
    test_all_lengths();
    test_full_transfer();
    test_frame_format();
    test_block_size_and_gap();
    test_both_directions();
    test_lost_frames();
    test_wrong_order_and_length();
    test_flow_faults();
    test_wait();
    test_dead_bus();
    test_foreign_and_malformed();
    test_interrupted_and_reset();
    return 0;
}
