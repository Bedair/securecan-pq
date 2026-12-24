/* cmac_sw, and cmac_hw's own code over a software AES in place of the AES block. */
#include <string.h>

#include "aes256_sw.h"
#include "check.h"
#include "cmac_hw.h"
#include "cmac_hw_port.h"
#include "crypto_checks.h"

static aes256_sw_t aes;
static bool key_loaded;
static uint32_t blocks_until_fault = UINT32_MAX;

bool aes_port_set_key(const uint32_t key[8])
{
    uint8_t bytes[32];

    for (uint32_t i = 0; i < 32U; i++) {
        bytes[i] = (uint8_t)(key[i / 4U] >> (24U - 8U * (i % 4U)));
    }
    aes256_sw_init(&aes, bytes);
    key_loaded = true;
    return true;
}

bool aes_port_encrypt(uint32_t block[4])
{
    CHECK(key_loaded);
    if (blocks_until_fault == 0U) {
        return false;
    }
    blocks_until_fault--;
    aes256_sw_encrypt(&aes, (uint8_t *)block);
    return true;
}

void aes_port_clear(void)
{
    key_loaded = false;
}

static void expect_passed(check_result_t r)
{
    CHECK(r.run > 0U);
    CHECK(r.failed == 0U);
}

static void test_aes_fault(void)
{
    static const uint8_t key[CMAC_KEY_BYTES] = {1};
    static const uint8_t zero[CMAC_TAG_BYTES];
    uint8_t msg[40] = {2};
    uint8_t tag[CMAC_TAG_BYTES];
    cmac_hw_t ctx;

    blocks_until_fault = 0;
    CHECK(!cmac_hw_init(&ctx, key));
    blocks_until_fault = UINT32_MAX;
    CHECK(!cmac_hw_sign(&ctx, msg, sizeof msg, tag, sizeof tag)); /* Still unusable */

    CHECK(cmac_hw_init(&ctx, key));
    for (uint32_t block = 0; block < 3U; block++) {
        memset(tag, 0xA5, sizeof tag);
        blocks_until_fault = block;
        CHECK(!cmac_hw_sign(&ctx, msg, sizeof msg, tag, sizeof tag));
        CHECK(memcmp(tag, zero, sizeof tag) == 0);
        blocks_until_fault = block;
        CHECK(!cmac_hw_verify(&ctx, msg, sizeof msg, zero, sizeof zero)); /* No free pass */
    }
    blocks_until_fault = UINT32_MAX;
    CHECK(cmac_hw_sign(&ctx, msg, sizeof msg, tag, sizeof tag));
    CHECK(cmac_hw_verify(&ctx, msg, sizeof msg, tag, sizeof tag));
    cmac_hw_clear(&ctx);
    CHECK(!key_loaded);
}

int main(void)
{
    expect_passed(check_cmac_sw());
    expect_passed(check_cmac_hw());
    expect_passed(check_cmac_match());
    test_aes_fault();
    return 0;
}
