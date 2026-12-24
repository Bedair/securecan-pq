#include "freshness.h"

void freshness_tx_init(freshness_tx_t *tx, uint32_t rekey_at, uint32_t limit)
{
    tx->next = 0;
    tx->rekey_at = rekey_at;
    tx->limit = limit;
}

bool freshness_tx_peek(const freshness_tx_t *tx, uint32_t *counter)
{
    *counter = tx->next;
    return tx->next < tx->limit;
}

void freshness_tx_used(freshness_tx_t *tx)
{
    tx->next++;
}

bool freshness_tx_needs_rekey(const freshness_tx_t *tx)
{
    return tx->next >= tx->rekey_at;
}

void freshness_rx_init(freshness_rx_t *rx)
{
    rx->next = 0;
}

freshness_t freshness_rx_check(const freshness_rx_t *rx, uint32_t counter)
{
    if (counter < rx->next) {
        return FRESHNESS_STALE;
    }
    /* next is last + 1, so this is counter <= last + window. */
    if (counter - rx->next >= FRESHNESS_WINDOW || counter >= FRESHNESS_LIMIT) {
        return FRESHNESS_TOO_FAR;
    }
    return FRESHNESS_OK;
}

void freshness_rx_accept(freshness_rx_t *rx, uint32_t counter)
{
    rx->next = counter + 1U;
}
