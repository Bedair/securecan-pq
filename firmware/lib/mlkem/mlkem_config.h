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

/* Portable C backend: MLK_CONFIG_USE_NATIVE_BACKEND_ARITH and
 * MLK_CONFIG_USE_NATIVE_BACKEND_FIPS202 are deliberately not defined. */

#if defined(MLKEM_KAT_BUILD)
#if defined(__arm__)
#error "MLKEM_KAT_BUILD is for host known-answer tests only"
#endif
/* The library's KAT generator needs key generation and the internal SHAKE256. */
#elif defined(MLKEM_KEYGEN_BUILD)
#if defined(__arm__)
#error "MLKEM_KEYGEN_BUILD is for tools/keygen on the PC only"
#endif
#define MLK_CONFIG_INTERNAL_API_QUALIFIER static
#else
/* Key pairs are generated on the PC (tools/provision.py), never on a node. */
#define MLK_CONFIG_NO_KEYPAIR_API
/* Monolithic build: only the public API leaves the compilation unit. */
#define MLK_CONFIG_INTERNAL_API_QUALIFIER static
#endif

#endif /* MLKEM_CONFIG_H */
