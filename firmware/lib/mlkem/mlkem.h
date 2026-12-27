/*
 * ML-KEM-768 (FIPS 203) key generation, encapsulation and decapsulation: a thin wrapper over mlkem-native.
 */
#ifndef MLKEM_H
#define MLKEM_H

#include <stddef.h>
#include <stdint.h>

#define MLKEM_EK_BYTES 1184U /* encapsulation (public) key */
#define MLKEM_DK_BYTES 2400U /* decapsulation (secret) key */
#define MLKEM_CT_BYTES 1088U /* ciphertext */
#define MLKEM_SS_BYTES 32U   /* shared secret */

typedef enum
{
  MLKEM_OK = 0,
  MLKEM_ERR_RNG,    /* randombytes() reported a failure */
  MLKEM_ERR_KEY,    /* the key failed the FIPS 203 input check */
  MLKEM_ERR_INTERNAL
} mlkem_status_t;

/*
 * Random number hook, called by mlkem_keypair() and mlkem_encaps(). Not defined by this module: each build must
 * supply exactly one (hardware TRNG on target, test-only RNG in host tests), and a build that
 * supplies none fails to link. Must fill buf with n bytes and return 0, or return non-zero.
 */
int randombytes(uint8_t *buf, size_t n);

/*
 * Make a key pair. On any error, both keys are all zero.
 */
__attribute__((warn_unused_result)) mlkem_status_t
mlkem_keypair(uint8_t ek[MLKEM_EK_BYTES], uint8_t dk[MLKEM_DK_BYTES]);

/*
 * Encapsulate to the peer's key ek: writes the ciphertext ct and the shared secret ss.
 * On any error, ct and ss are all zero.
 */
__attribute__((warn_unused_result)) mlkem_status_t
mlkem_encaps(uint8_t ct[MLKEM_CT_BYTES], uint8_t ss[MLKEM_SS_BYTES],
             const uint8_t ek[MLKEM_EK_BYTES]);

/*
 * Decapsulate ct with the node's own key dk. On any error, ss is all zero.
 *
 * MLKEM_OK does NOT mean that ct was genuine: for a modified ciphertext, FIPS 203 returns a
 * pseudorandom secret instead of an error (implicit rejection). Only the handshake's key
 * confirmation detects that case.
 */
__attribute__((warn_unused_result)) mlkem_status_t
mlkem_decaps(uint8_t ss[MLKEM_SS_BYTES], const uint8_t ct[MLKEM_CT_BYTES],
             const uint8_t dk[MLKEM_DK_BYTES]);

#endif /* MLKEM_H */
