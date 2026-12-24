/* What trng needs from the hardware. Implemented by app/port_crypto.c. */
#ifndef TRNG_PORT_H
#define TRNG_PORT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Reads count random words. False if a health test, the clock check or a time limit failed at any
 * point during the read; the words must then not be used. */
bool trng_port_read(uint32_t *words, size_t count);

/* Restarts the generator after a fault, including its start-up tests. */
bool trng_port_recover(void);

#endif
