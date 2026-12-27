#include "x25519.h"

#include "monocypher.h"
#include "secmem.h"
#include "trng.h"

bool x25519_keypair(uint8_t secret[X25519_BYTES], uint8_t public_key[X25519_BYTES])
{
    if (randombytes(secret, X25519_BYTES) != 0) {
        secmem_zero(secret, X25519_BYTES);
        secmem_zero(public_key, X25519_BYTES);
        return false;
    }
    crypto_x25519_public_key(public_key, secret);
    return true;
}

bool x25519_shared(uint8_t shared[X25519_BYTES], const uint8_t secret[X25519_BYTES],
                   const uint8_t peer_key[X25519_BYTES])
{
    static const uint8_t ZERO[X25519_BYTES];

    crypto_x25519(shared, secret, peer_key);
    return !secmem_equal(shared, ZERO, X25519_BYTES);
}
