/* randombytes() over a fake generator: what happens when the hardware reports faults. */
#if defined(__arm__)
#error "The fake generator in test_trng.c is not random and must never be built into firmware"
#endif
#include <string.h>

#include "check.h"
#include "trng.h"
#include "trng_port.h"

static uint32_t next_word = 1;
static uint32_t failing_reads;    /* This many reads fail, starting now */
static uint32_t failing_recovers; /* The same for recoveries */
static uint32_t recovers;
static bool faulty; /* After a fault, until a recovery */

bool trng_port_read(uint32_t *words, size_t count)
{
    CHECK(!faulty); /* Never read a generator that has not recovered */
    for (size_t i = 0; i < count; i++) {
        words[i] = next_word++;
    }
    if (failing_reads > 0U) {
        failing_reads--;
        faulty = true;
        return false; /* Leaves bad words behind */
    }
    return true;
}

bool trng_port_recover(void)
{
    recovers++;
    if (failing_recovers > 0U) {
        failing_recovers--;
        return false;
    }
    faulty = false;
    return true;
}

static bool all_zero(const uint8_t *data, size_t len)
{
    for (size_t i = 0; i < len; i++) {
        if (data[i] != 0U) {
            return false;
        }
    }
    return true;
}

int main(void)
{
    uint8_t buf[80];
    uint32_t words[10];

    /* Every length is filled exactly. */
    for (size_t n = 0; n <= 70U; n++) {
        memset(buf, 0, sizeof buf);
        next_word = 0x01010101U;
        CHECK(randombytes(buf, n) == 0);
        CHECK(all_zero(buf + n, sizeof buf - n));
        CHECK(n == 0U || buf[n - 1U] != 0U);
    }
    CHECK(recovers == 0U && trng_faults() == 0U);

    /* One fault: recovered, and none of the words read during the fault are used. */
    next_word = 1;
    failing_reads = 1;
    CHECK(randombytes((uint8_t *)words, sizeof words) == 0);
    CHECK(words[0] == 9U && recovers == 1U && trng_faults() == 1U);

    /* Permanent fault, in the first and in a later chunk: error, output cleared. */
    failing_reads = UINT32_MAX;
    memset(buf, 0xA5, sizeof buf);
    CHECK(randombytes(buf, sizeof buf) == -1 && all_zero(buf, sizeof buf));
    CHECK(trng_faults() == 1U + TRNG_ATTEMPTS);

    /* A failed recovery counts as an attempt; the generator is not read. */
    failing_reads = 1;
    failing_recovers = TRNG_ATTEMPTS;
    faulty = false;
    CHECK(randombytes(buf, 1U) == -1);
    failing_recovers = 0;
    failing_reads = 0;
    faulty = false;
    CHECK(randombytes(buf, sizeof buf) == 0);
    return 0;
}
