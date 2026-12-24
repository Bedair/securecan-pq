/* Freshness counters: one per session, starting at 0, sent in full in every frame. */
#ifndef FRESHNESS_H
#define FRESHNESS_H

#include <stdbool.h>
#include <stdint.h>

#define FRESHNESS_WINDOW   4096U       /* Accepted: last < counter <= last + window */
#define FRESHNESS_LIMIT    0x80000000U /* No counter from here on is ever used */
#define FRESHNESS_REKEY_AT (FRESHNESS_LIMIT - 65536U) /* 22 minutes earlier at 50 frames/s */

typedef struct {
    uint32_t next;
    uint32_t rekey_at;
    uint32_t limit;
} freshness_tx_t;

/* Limits other than FRESHNESS_REKEY_AT and FRESHNESS_LIMIT are for tests. */
void freshness_tx_init(freshness_tx_t *tx, uint32_t rekey_at, uint32_t limit);

/* The counter for the next frame. False once they are used up: nothing may be sent any more. */
bool freshness_tx_peek(const freshness_tx_t *tx, uint32_t *counter);
void freshness_tx_used(freshness_tx_t *tx); /* The frame with that counter was sent */

bool freshness_tx_needs_rekey(const freshness_tx_t *tx);

typedef enum { FRESHNESS_OK, FRESHNESS_STALE, FRESHNESS_TOO_FAR } freshness_t;

typedef struct {
    uint32_t next; /* Lowest counter still acceptable: last + 1, or 0 at first */
} freshness_rx_t;

void freshness_rx_init(freshness_rx_t *rx);

/* Judges a counter without changing anything. */
freshness_t freshness_rx_check(const freshness_rx_t *rx, uint32_t counter);

/* Only for a counter that was judged OK and whose tag is right. */
void freshness_rx_accept(freshness_rx_t *rx, uint32_t counter);

#endif
