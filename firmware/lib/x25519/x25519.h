/* X25519 (RFC 7748): a thin wrapper over Monocypher, with the checks that the library leaves to its
 * caller. */
#ifndef X25519_H
#define X25519_H

#include <stdbool.h>
#include <stdint.h>

#define X25519_BYTES 32U /* Private key, public key and shared secret */

/* Makes a key pair from the TRNG. False, with both keys zero, if there are no random numbers. */
__attribute__((warn_unused_result)) bool x25519_keypair(uint8_t secret[X25519_BYTES],
                                                        uint8_t public_key[X25519_BYTES]);

/* False if the shared secret is all zero (RFC 7748, section 6.1): peer_key is then a point of low order,
 * and the result would not depend on our own key. */
__attribute__((warn_unused_result)) bool x25519_shared(uint8_t shared[X25519_BYTES],
                                                       const uint8_t secret[X25519_BYTES],
                                                       const uint8_t peer_key[X25519_BYTES]);

#endif
