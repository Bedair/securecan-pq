#include "cli.h"

#include <stdatomic.h>
#include <stdbool.h>
#include <string.h>

#include "secmem.h"

#define MASK (CLI_BUFFER - 1U)
_Static_assert((CLI_BUFFER & MASK) == 0U, "buffer size must be a power of two");

/* The interrupt moves head, the main loop moves tail. */
static uint8_t buffer[CLI_BUFFER];
static atomic_uint head;
static atomic_uint tail;
static atomic_bool lost; /* A byte did not fit */

static char line[CLI_MAX_LINE + 1U];
static size_t line_len;
static bool line_bad;

static const cli_command_t *commands;
static size_t command_count;
static void (*rejected)(const char *why);

void cli_init(const cli_command_t *list, size_t count, void (*on_rejected)(const char *why))
{
    commands = list;
    command_count = count;
    rejected = on_rejected;
    line_len = 0;
    line_bad = false;
    atomic_store(&tail, atomic_load(&head));
    atomic_store(&lost, false);
}

void cli_isr_received(uint8_t byte)
{
    unsigned h = atomic_load_explicit(&head, memory_order_relaxed);

    if (h - atomic_load_explicit(&tail, memory_order_acquire) >= CLI_BUFFER) {
        atomic_store(&lost, true);
        return;
    }
    buffer[h & MASK] = byte;
    atomic_store_explicit(&head, h + 1U, memory_order_release);
}

static bool take_byte(uint8_t *byte)
{
    unsigned t = atomic_load_explicit(&tail, memory_order_relaxed);

    if (t == atomic_load_explicit(&head, memory_order_acquire)) {
        return false;
    }
    *byte = buffer[t & MASK];
    buffer[t & MASK] = 0;
    atomic_store_explicit(&tail, t + 1U, memory_order_release);
    return true;
}

static void run_line(void)
{
    for (size_t i = 0; i < command_count; i++) {
        size_t n = strlen(commands[i].name);

        if (strncmp(line, commands[i].name, n) == 0 && (line[n] == ' ' || line[n] == '\0')) {
            commands[i].run(line[n] == ' ' ? &line[n + 1U] : &line[n]);
            return;
        }
    }
    rejected("UNKNOWN");
}

void cli_poll(void)
{
    uint8_t byte;

    while (take_byte(&byte)) {
        if (byte != '\n' && byte != '\r') {
            if (line_len < CLI_MAX_LINE) {
                line[line_len++] = (char)byte;
            } else {
                line_bad = true;
            }
            continue;
        }
        if (line_len == 0U && !line_bad) {
            continue; /* Empty line, or the second half of CR LF */
        }
        line[line_len] = '\0';
        if (atomic_exchange(&lost, false) || line_bad) {
            rejected("TOO_LONG");
        } else {
            run_line();
        }
        secmem_zero(line, sizeof line);
        line_len = 0;
        line_bad = false;
        return;
    }
}
