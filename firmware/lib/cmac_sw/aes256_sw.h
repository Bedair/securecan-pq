/* AES-256 encryption (FIPS 197) in portable C, one 1 KB table. For cmac_sw only. */
#ifndef AES256_SW_H
#define AES256_SW_H

#include <stdint.h>

typedef struct {
    uint32_t round_keys[60];
} aes256_sw_t;

void aes256_sw_init(aes256_sw_t *aes, const uint8_t key[32]);

/* Encrypts one block in place. */
void aes256_sw_encrypt(const aes256_sw_t *aes, uint8_t block[16]);

#endif
