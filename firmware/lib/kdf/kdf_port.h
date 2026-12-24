/* What kdf needs from the hardware. Implemented by app/port_crypto.c, and in the host tests by a
 * software SHA-256. */
#ifndef KDF_PORT_H
#define KDF_PORT_H

#include "kdf.h"

bool hash_port_sha256(const kdf_part_t *parts, size_t count, uint8_t digest[KDF_HASH_BYTES]);
bool hash_port_hmac(const uint8_t *key, size_t key_len, const kdf_part_t *parts, size_t count,
                    uint8_t mac[KDF_HASH_BYTES]);

/* Removes the last digest and any buffered input from the hardware and its driver. */
void hash_port_clear(void);

#endif
