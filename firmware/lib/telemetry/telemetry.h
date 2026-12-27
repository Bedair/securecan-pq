/* Telemetry: one JSON object per line, sent without blocking.
 *
 *   telemetry_begin("stat");
 *   telemetry_uint("sent", 42);
 *   telemetry_end();            ->  {"n":"A","t":"stat","sent":42}
 *
 * Never pass key material: everything given to this module leaves the board. */
#ifndef TELEMETRY_H
#define TELEMETRY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define TELEMETRY_MAX_LINE 256U  /* Including the line end */
#define TELEMETRY_BUFFER   2048U /* Queued output; a power of two */

void telemetry_init(const char *node);

/* Keys and strings must be plain text; characters that need escaping in JSON are replaced by '?'. */
void telemetry_begin(const char *type);
void telemetry_uint(const char *key, uint32_t value);
void telemetry_hundredths(const char *key, uint32_t value); /* 123 is sent as 1.23 */
void telemetry_str(const char *key, const char *value);

/* Queues the line. A line that is too long or does not fit is dropped whole; returns false. */
bool telemetry_end(void);

/* Starts sending queued output when the port is free. Call from the main loop. */
void telemetry_poll(void);

/* Characters that still fit into the queue. */
uint32_t telemetry_free(void);

uint32_t telemetry_dropped(void);

/* Implemented by the target (app/port_uart.c) and by a fake in the host tests. */
bool telemetry_port_busy(void);
void telemetry_port_write(const char *data, size_t len); /* data stays valid until not busy */

#endif
