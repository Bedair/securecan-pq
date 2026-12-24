/* What cmac_hw needs from the hardware. Implemented by app/port_crypto.c, and in the host tests by
 * a software AES. */
#ifndef CMAC_HW_PORT_H
#define CMAC_HW_PORT_H

#include <stdbool.h>
#include <stdint.h>

/* Loads a 256-bit key: 8 big-endian words, first key byte in the top byte of key[0]. */
bool aes_port_set_key(const uint32_t key[8]);

/* Encrypts one block in place with the loaded key; bytes in message order. */
bool aes_port_encrypt(uint32_t block[4]);

/* Removes the key from the hardware. */
void aes_port_clear(void);

#endif
