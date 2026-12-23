/*
 * Test-only randombytes() for host builds: the library's deterministic "notrandombytes"
 * stream, which its test vectors are based on, plus failure injection.
 */
#if !defined(__linux__) || defined(__arm__)
#error "test_only_rng.c is deterministic and must never be built into firmware"
#endif

/* Rename the library's test function so that this file can define the hook around it. */
#define randombytes notrandombytes
#include "notrandombytes/notrandombytes.c"
#undef randombytes

#include "mlkem.h"
#include "test_only_rng.h"

static bool rng_fails;

void test_only_rng_reset(void)
{
  randombytes_reset();
}

void test_only_rng_set_failure(bool fail)
{
  rng_fails = fail;
}

int randombytes(uint8_t *buf, size_t n)
{
  return rng_fails ? -1 : notrandombytes(buf, n);
}
