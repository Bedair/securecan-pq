/* The bring-up link test must notice every kind of damage it claims to detect. */
#include "check.h"
#include "link_test.h"

static void feed(link_test_rx_t *rx, uint32_t counter)
{
    can_frame_t f;
    link_test_make(&f, LINK_TEST_ID_PING, counter);
    CHECK(link_test_check(rx, &f));
}

int main(void)
{
    can_frame_t f;

    /* A node that expects counting to start at zero: 0,1,2 then a gap of two, then a repeat. */
    link_test_rx_t a = {.synced = true};
    feed(&a, 0);
    feed(&a, 1);
    feed(&a, 2);
    CHECK(a.good == 3 && a.lost == 0);
    feed(&a, 5);
    CHECK(a.lost == 2 && a.next == 6);
    feed(&a, 5);
    CHECK(a.repeats == 1 && a.next == 6 && a.lost == 2);
    feed(&a, 0);
    CHECK(a.restarts == 1 && a.next == 1 && a.lost == 2);

    link_test_rx_t missed_first = {.synced = true};
    feed(&missed_first, 1);
    CHECK(missed_first.lost == 1);

    /* A node that joins late takes the first number as its start. */
    link_test_rx_t b = {0};
    feed(&b, 700);
    feed(&b, 701);
    CHECK(b.lost == 0 && b.good == 2);

    /* Any single flipped bit is noticed: as damage, or as a wrong number. */
    for (unsigned bit = 0; bit < 512; bit++) {
        link_test_rx_t rx = {.synced = true, .next = 0x01020304};
        link_test_make(&f, LINK_TEST_ID_PING, 0x01020304);
        f.data[bit / 8] ^= (uint8_t)(1U << (bit % 8));
        link_test_check(&rx, &f);
        CHECK(rx.bad + rx.lost + rx.repeats + rx.restarts > 0);
    }

    link_test_rx_t c = {0};
    link_test_make(&f, LINK_TEST_ID_PING, 0);
    f.len = 48;
    CHECK(!link_test_check(&c, &f) && c.bad == 1);
    return 0;
}
