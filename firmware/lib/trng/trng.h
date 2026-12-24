/* randombytes() from the hardware random number generator; mlkem.h declares it for ML-KEM.
 *
 *   int randombytes(uint8_t *buf, size_t n);
 *
 * Returns 0 only if every byte came from a generator that reported no fault. After a fault it
 * recovers the generator and tries again, TRNG_ATTEMPTS times in all; then it clears buf and
 * returns -1. There is no fallback source: without good random numbers there is no session. */
#ifndef TRNG_H
#define TRNG_H

#include <stddef.h>
#include <stdint.h>

#define TRNG_ATTEMPTS 3U

int randombytes(uint8_t *buf, size_t n);

/* Faults seen since start-up, including those a retry solved. */
uint32_t trng_faults(void);

#endif
