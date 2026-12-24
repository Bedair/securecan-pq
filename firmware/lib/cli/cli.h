/* Commands from the PC: one per line, "<NAME> <arguments>", over the virtual COM port.
 * Input is never echoed, because PROV lines carry keys, and it is cleared once handled. */
#ifndef CLI_H
#define CLI_H

#include <stddef.h>
#include <stdint.h>

#define CLI_MAX_LINE 160U /* Without the line end */
#define CLI_BUFFER   512U /* Bytes held between interrupt and main loop; a power of two */

typedef struct {
    const char *name;
    void (*run)(const char *args); /* The text after the name and one space; may be empty */
} cli_command_t;

/* rejected is called with "UNKNOWN" or "TOO_LONG" for lines that cannot be run. */
void cli_init(const cli_command_t *commands, size_t count, void (*rejected)(const char *why));

/* From the receive interrupt. */
void cli_isr_received(uint8_t byte);

/* Runs at most one complete line. */
void cli_poll(void);

#endif
