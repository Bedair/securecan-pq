#include "telemetry.h"

#define BUFFER_MASK (TELEMETRY_BUFFER - 1U)
_Static_assert((TELEMETRY_BUFFER & BUFFER_MASK) == 0U, "buffer size must be a power of two");

static const char *node_name;
static char line[TELEMETRY_MAX_LINE];
static size_t line_len;
static bool line_overflow;

static char buffer[TELEMETRY_BUFFER];
static uint32_t head;      /* Next byte to queue */
static uint32_t tail;      /* Oldest byte not yet sent completely */
static uint32_t in_flight; /* Bytes handed to the port, starting at tail */
static uint32_t dropped;

static void put_char(char c)
{
    if (line_len < sizeof line) {
        line[line_len++] = c;
    } else {
        line_overflow = true;
    }
}

static void put_text(const char *s)
{
    for (; *s != '\0'; s++) {
        bool plain = *s >= ' ' && *s <= '~' && *s != '"' && *s != '\\';
        put_char(plain ? *s : '?');
    }
}

static void put_string(const char *s)
{
    put_char('"');
    put_text(s);
    put_char('"');
}

static void put_key(const char *key)
{
    put_char(',');
    put_string(key);
    put_char(':');
}

void telemetry_init(const char *node)
{
    node_name = node;
    head = 0U;
    tail = 0U;
    in_flight = 0U;
    dropped = 0U;
}

void telemetry_begin(const char *type)
{
    line_len = 0U;
    line_overflow = false;
    put_char('{');
    put_string("n");
    put_char(':');
    put_string(node_name);
    telemetry_str("t", type);
}

/* At least min_digits digits. */
static void put_uint(uint32_t value, size_t min_digits)
{
    char digits[10];
    size_t n = 0U;

    do {
        digits[n++] = (char)('0' + (value % 10U));
        value /= 10U;
    } while (value != 0U || n < min_digits);
    while (n > 0U) {
        put_char(digits[--n]);
    }
}

void telemetry_uint(const char *key, uint32_t value)
{
    put_key(key);
    put_uint(value, 1U);
}

void telemetry_hundredths(const char *key, uint32_t value)
{
    put_key(key);
    put_uint(value / 100U, 1U);
    put_char('.');
    put_uint(value % 100U, 2U);
}

void telemetry_str(const char *key, const char *value)
{
    put_key(key);
    put_string(value);
}

bool telemetry_end(void)
{
    put_char('}');
    put_char('\r');
    put_char('\n');
    if (line_overflow || line_len > TELEMETRY_BUFFER - (head - tail)) {
        dropped++;
        return false;
    }
    for (size_t i = 0U; i < line_len; i++) {
        buffer[head & BUFFER_MASK] = line[i];
        head++;
    }
    return true;
}

void telemetry_poll(void)
{
    if (telemetry_port_busy()) {
        return;
    }
    tail += in_flight;
    in_flight = head - tail;
    if (in_flight == 0U) {
        return;
    }
    uint32_t to_wrap = TELEMETRY_BUFFER - (tail & BUFFER_MASK);
    if (in_flight > to_wrap) {
        in_flight = to_wrap;
    }
    telemetry_port_write(&buffer[tail & BUFFER_MASK], in_flight);
}

uint32_t telemetry_free(void)
{
    return TELEMETRY_BUFFER - (head - tail);
}

uint32_t telemetry_dropped(void)
{
    return dropped;
}
