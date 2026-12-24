/* Fake AES block for host tests: cmac_hw's port over the software AES. */
#include "test_only_aes.h"

#include "aes256_sw.h"
#include "check.h"
#include "cmac_hw_port.h"

static aes256_sw_t aes;
bool test_only_aes_key_loaded;
uint32_t test_only_aes_blocks_until_fault = UINT32_MAX;

bool aes_port_set_key(const uint32_t key[8])
{
    uint8_t bytes[32];

    for (uint32_t i = 0; i < 32U; i++) {
        bytes[i] = (uint8_t)(key[i / 4U] >> (24U - 8U * (i % 4U)));
    }
    aes256_sw_init(&aes, bytes);
    test_only_aes_key_loaded = true;
    return true;
}

bool aes_port_encrypt(uint32_t block[4])
{
    CHECK(test_only_aes_key_loaded);
    if (test_only_aes_blocks_until_fault == 0U) {
        return false;
    }
    test_only_aes_blocks_until_fault--;
    aes256_sw_encrypt(&aes, (uint8_t *)block);
    return true;
}

void aes_port_clear(void)
{
    test_only_aes_key_loaded = false;
}
