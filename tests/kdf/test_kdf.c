#include <string.h>

#include "check.h"
#include "crypto_checks.h"
#include "kdf.h"
#include "test_only_sha256.h"

static void test_hash_fault(void)
{
    static const uint8_t zero[64];
    const kdf_part_t part = {"abc", 3U};
    uint8_t out[64];

    test_only_hash_fails = true;
    memset(out, 0xA5, sizeof out);
    CHECK(!kdf_sha256(&part, 1U, out) && memcmp(out, zero, KDF_HASH_BYTES) == 0);
    memset(out, 0xA5, sizeof out);
    CHECK(!kdf_extract(NULL, 0U, &part, 1U, out) && memcmp(out, zero, KDF_HASH_BYTES) == 0);
    memset(out, 0xA5, sizeof out);
    CHECK(!kdf_hkdf(NULL, 0U, &part, 1U, &part, 1U, out, sizeof out));
    CHECK(memcmp(out, zero, sizeof out) == 0);
    CHECK(!test_only_hash_holds_secret);
    test_only_hash_fails = false;
}

static void test_output_limit(void)
{
    static uint8_t out[KDF_MAX_OUTPUT + 1U];
    const uint8_t prk[KDF_HASH_BYTES] = {1};

    CHECK(kdf_expand(prk, NULL, 0U, out, KDF_MAX_OUTPUT));
    CHECK(!kdf_expand(prk, NULL, 0U, out, KDF_MAX_OUTPUT + 1U));
}

int main(void)
{
    check_result_t r = check_sha256();
    CHECK(r.run > 0U && r.failed == 0U);
    r = check_hkdf();
    CHECK(r.run > 0U && r.failed == 0U);
    CHECK(!test_only_hash_holds_secret);
    test_hash_fault();
    test_output_limit();
    return 0;
}
