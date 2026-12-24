/* cmac_sw, and cmac_hw's own code over a software AES in place of the AES block. */
#include <string.h>

#include "check.h"
#include "cmac_hw.h"
#include "crypto_checks.h"
#include "test_only_aes.h"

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

    test_only_aes_blocks_until_fault = 0;
    CHECK(!cmac_hw_init(&ctx, key));
    test_only_aes_blocks_until_fault = UINT32_MAX;
    CHECK(!cmac_hw_sign(&ctx, msg, sizeof msg, tag, sizeof tag)); /* Still unusable */

    CHECK(cmac_hw_init(&ctx, key));
    for (uint32_t block = 0; block < 3U; block++) {
        memset(tag, 0xA5, sizeof tag);
        test_only_aes_blocks_until_fault = block;
        CHECK(!cmac_hw_sign(&ctx, msg, sizeof msg, tag, sizeof tag));
        CHECK(memcmp(tag, zero, sizeof tag) == 0);
        test_only_aes_blocks_until_fault = block;
        CHECK(!cmac_hw_verify(&ctx, msg, sizeof msg, zero, sizeof zero)); /* No free pass */
    }
    test_only_aes_blocks_until_fault = UINT32_MAX;
    CHECK(cmac_hw_sign(&ctx, msg, sizeof msg, tag, sizeof tag));
    CHECK(cmac_hw_verify(&ctx, msg, sizeof msg, tag, sizeof tag));
    cmac_hw_clear(&ctx);
    CHECK(!test_only_aes_key_loaded);
}

int main(void)
{
    expect_passed(check_cmac_sw());
    expect_passed(check_cmac_hw());
    expect_passed(check_cmac_match());
    test_aes_fault();
    return 0;
}
