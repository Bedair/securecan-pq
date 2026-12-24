/* Deterministic RNG for host tests only. NOT RANDOM: never use it in firmware. */
#ifndef TEST_ONLY_RNG_H
#define TEST_ONLY_RNG_H

#include <stdbool.h>

/* Restart the deterministic stream from its beginning. */
void test_only_rng_reset(void);

/* While set, randombytes() returns an error. */
void test_only_rng_set_failure(bool fail);

/* The given call of randombytes() from now on (1 = the next) returns an error, once. 0 = none. */
void test_only_rng_fail_once(unsigned call);

#endif /* TEST_ONLY_RNG_H */
