/* telemetry against a fake serial port. */
#include <string.h>

#include "check.h"
#include "telemetry.h"

static char out[100000];
static size_t out_len;
static bool busy;

bool telemetry_port_busy(void)
{
    return busy;
}

void telemetry_port_write(const char *data, size_t len)
{
    CHECK(len > 0 && out_len + len < sizeof out);
    memcpy(out + out_len, data, len);
    out_len += len;
    out[out_len] = '\0';
}

static void drain(void)
{
    for (int i = 0; i < 4; i++) {
        telemetry_poll();
    }
}

static void reset(void)
{
    telemetry_init("A");
    out_len = 0;
    out[0] = '\0';
    busy = false;
}

int main(void)
{
    reset();
    telemetry_begin("x");
    telemetry_hundredths("a", 0);
    telemetry_hundredths("b", 7);
    telemetry_hundredths("c", 10050);
    CHECK(telemetry_end());
    drain();
    CHECK(strcmp(out, "{\"n\":\"A\",\"t\":\"x\",\"a\":0.00,\"b\":0.07,\"c\":100.50}\n") == 0 ||
          strcmp(out, "{\"n\":\"A\",\"t\":\"x\",\"a\":0.00,\"b\":0.07,\"c\":100.50}\r\n") == 0);

    char long_text[300];

    reset();
    telemetry_begin("link");
    telemetry_uint("zero", 0);
    telemetry_uint("ctr", 1042);
    telemetry_uint("max", UINT32_MAX);
    telemetry_str("why", "STALE");
    CHECK(telemetry_end());
    CHECK(out_len == 0); /* Queued only: sending is telemetry_poll's job. */
    drain();
    CHECK(strcmp(out, "{\"n\":\"A\",\"t\":\"link\",\"zero\":0,\"ctr\":1042,"
                      "\"max\":4294967295,\"why\":\"STALE\"}\r\n") == 0);

    /* Characters that would break the JSON line are replaced. */
    reset();
    telemetry_begin("x");
    telemetry_str("s", "a\"b\\c\nd\x80");
    CHECK(telemetry_end());
    drain();
    CHECK(strcmp(out, "{\"n\":\"A\",\"t\":\"x\",\"s\":\"a?b?c?d?\"}\r\n") == 0);

    /* Too long: dropped whole, and the next line is unaffected. */
    reset();
    memset(long_text, 'x', sizeof long_text);
    long_text[sizeof long_text - 1] = '\0';
    telemetry_begin("x");
    telemetry_str("s", long_text);
    CHECK(!telemetry_end() && telemetry_dropped() == 1);
    telemetry_begin("y");
    CHECK(telemetry_end());
    drain();
    CHECK(strcmp(out, "{\"n\":\"A\",\"t\":\"y\"}\r\n") == 0);

    /* Port stuck: lines are dropped whole, and what was queued comes out intact later. */
    reset();
    busy = true;
    unsigned queued = 0;
    for (unsigned i = 0; i < 200; i++) {
        telemetry_begin("n");
        telemetry_uint("i", 1000 + i);
        queued += telemetry_end() ? 1 : 0;
        telemetry_poll();
    }
    CHECK(out_len == 0 && queued == TELEMETRY_BUFFER / 28 && telemetry_dropped() == 200 - queued);
    busy = false;
    drain();
    CHECK(out_len == queued * 28);

    /* Round the buffer many times: every line arrives once, in order. */
    reset();
    for (unsigned i = 0; i < 3000; i++) {
        telemetry_begin("n");
        telemetry_uint("i", 1000 + i);
        CHECK(telemetry_end());
        telemetry_poll();
        telemetry_poll();
    }
    drain();
    char *p = out;
    for (unsigned i = 0; i < 3000; i++) {
        char expected[40];
        int n = snprintf(expected, sizeof expected, "{\"n\":\"A\",\"t\":\"n\",\"i\":%u}\r\n", 1000 + i);
        CHECK(strncmp(p, expected, (size_t)n) == 0);
        p += n;
    }
    CHECK(p == out + out_len && telemetry_dropped() == 0);
    return 0;
}
