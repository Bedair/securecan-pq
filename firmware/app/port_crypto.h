/* Start-up of the AES, HASH and RNG blocks. The functions the crypto modules call are declared in
 * their own port headers (cmac_hw_port.h, kdf_port.h, trng_port.h). */
#ifndef PORT_CRYPTO_H
#define PORT_CRYPTO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "kdf.h"

/* False if a block does not start, including the RNG's start-up health tests. */
bool port_crypto_init(void);

/* True if the RNG runs ST's NIST SP 800-90B candidate settings with clock error detection on. */
bool port_crypto_rng_config_ok(void);

/* Test only: stops (or restarts) the RNG's clock to provoke a fault. */
void port_crypto_test_rng_clock(bool on);

/* Fast SHA-256 for public data only, straight on the HASH registers. Main loop only. */
bool port_crypto_sha256_public(const kdf_part_t *parts, size_t count, uint8_t digest[KDF_HASH_BYTES]);

#endif
