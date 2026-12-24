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
static unsigned calls_until_failure;

void test_only_rng_reset(void)
{
  randombytes_reset();
}

void test_only_rng_set_failure(bool fail)
{
  rng_fails = fail;
}

void test_only_rng_fail_once(unsigned call)
{
  calls_until_failure = call;
}

int randombytes(uint8_t *buf, size_t n)
{
  if (calls_until_failure > 0 && --calls_until_failure == 0)
  {
    return -1;
  }
  return rng_fails ? -1 : notrandombytes(buf, n);
}
