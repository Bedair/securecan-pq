/*
 * mlkem-native configuration for SecureCAN PQ, selected with MLK_CONFIG_FILE.
 * Options are documented in third_party/mlkem-native/mlkem/mlkem_native_config.h;
 * anything not set here keeps the library default.
 */
#ifndef MLKEM_CONFIG_H
#define MLKEM_CONFIG_H

/* ML-KEM-768 only. */
#define MLK_CONFIG_PARAMETER_SET 768

#define MLK_CONFIG_NAMESPACE_PREFIX mlkem768_native

/* The library's own C code, unless the build selects XKCP's assembly for Keccak (mlkem.cmake). */
#if defined(MLKEM_XKCP)
#define MLK_CONFIG_USE_NATIVE_BACKEND_FIPS202
#define MLK_CONFIG_FIPS202_BACKEND_FILE "m33/mlkem_m33_fips202.h"

/* The defaults use the C library's memset(), which writes byte by byte: 242,000 cycles per encapsulation. */
#define MLK_CONFIG_CUSTOM_ZEROIZE
#define MLK_CONFIG_CUSTOM_MEMSET
#if !defined(__ASSEMBLER__)
#include <string.h>

#include "m33/mlkem_m33_zero.h"
#include "src/sys.h"
static MLK_INLINE void mlk_zeroize(void *ptr, size_t len) { mlkem_m33_zero(ptr, len); }
static MLK_INLINE void *mlk_memset(void *s, int c, size_t n)
{
  if (c != 0) /* A constant in every call */
  {
    return memset(s, c, n);
  }
  mlkem_m33_zero(s, n);
  return s;
}
#endif
#endif

#if defined(MLKEM_KAT_BUILD)
#if defined(__arm__)
#error "MLKEM_KAT_BUILD is for host known-answer tests only"
#endif
/* The library's KAT generator needs key generation and the internal SHAKE256. */
#else
/* Monolithic build: only the public API leaves the compilation unit. */
#define MLK_CONFIG_INTERNAL_API_QUALIFIER static
#endif

#endif /* MLKEM_CONFIG_H */
