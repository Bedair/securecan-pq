/* The x25519 wrapper: RFC 7748, Project Wycheproof, all-zero outputs, TRNG failure.
 *
 *   test_x25519 <x25519_test.json>     the normal run
 *   test_x25519 --million              RFC 7748's 1,000,000 iterations; takes a minute or more */
#include <string.h>

#include "check.h"
#include "crypto_checks.h"
#include "test_only_rng.h"
#include "x25519.h"

static bool all_zero(const uint8_t *data)
{
    static const uint8_t zero[X25519_BYTES];
    return memcmp(data, zero, sizeof zero) == 0;
}

/* Finds "name": "value" from *text on, moves behind it and returns the start of the value. */
static const char *field(const char **text, const char *name)
{
    char key[32];
    const char *value;

    snprintf(key, sizeof key, "\"%s\": \"", name);
    value = strstr(*text, key);
    CHECK(value != NULL);
    value += strlen(key);
    *text = strchr(value, '"');
    CHECK(*text != NULL);
    return value;
}

static void key_field(const char **text, const char *name, uint8_t out[X25519_BYTES])
{
    const char *hex = field(text, name);

    CHECK(*text - hex == 2 * (long)X25519_BYTES);
    for (size_t i = 0; i < X25519_BYTES; i++) {
        unsigned byte;
        CHECK(sscanf(hex + 2U * i, "%2x", &byte) == 1);
        out[i] = (uint8_t)byte;
    }
}

/* The file is fixed (its hash is a test of its own), so its regular layout can be relied on. Its
 * "acceptable" cases may be computed or refused. RFC 7748 says how to compute them, and this project
 * refuses exactly those whose result is all zero. */
static void test_wycheproof(const char *path)
{
    static char json[300000];
    FILE *file = fopen(path, "rb");
    const char *at = json;
    unsigned expected;
    unsigned run = 0;
    unsigned refused = 0;

    CHECK(file != NULL);
    size_t len = fread(json, 1, sizeof json - 1U, file);
    CHECK(len > 0U && len < sizeof json - 1U && fclose(file) == 0);
    CHECK(sscanf(strstr(json, "\"numberOfTests\":"), "\"numberOfTests\": %u", &expected) == 1);
    while ((at = strstr(at, "\"tcId\":")) != NULL) {
        uint8_t public_key[X25519_BYTES];
        uint8_t secret[X25519_BYTES];
        uint8_t want[X25519_BYTES];
        uint8_t got[X25519_BYTES];

        key_field(&at, "public", public_key);
        key_field(&at, "private", secret);
        key_field(&at, "shared", want);
        const char *result = field(&at, "result");
        bool ok = x25519_shared(got, secret, public_key);

        CHECK(memcmp(got, want, sizeof got) == 0);
        CHECK(ok == !all_zero(want));
        CHECK(ok || strncmp(result, "acceptable", 10) == 0); /* No "valid" case is refused */
        run++;
        refused += ok ? 0U : 1U;
    }
    CHECK(run == expected);
    CHECK(refused > 0U);
    printf("Wycheproof: %u cases, %u of them all zero and refused\n", run, refused);
}

static void test_trng_failure(void)
{
    uint8_t secret[X25519_BYTES];
    uint8_t public_key[X25519_BYTES];

    memset(secret, 0xA5, sizeof secret);
    memset(public_key, 0xA5, sizeof public_key);
    test_only_rng_set_failure(true);
    CHECK(!x25519_keypair(secret, public_key) && all_zero(secret) && all_zero(public_key));
    test_only_rng_set_failure(false);
    CHECK(x25519_keypair(secret, public_key));
}

int main(int argc, char **argv)
{
    CHECK(argc == 2);
    test_only_rng_reset();
    if (strcmp(argv[1], "--million") == 0) {
        CHECK(check_x25519_iterated(
            1000000, "7c3911e0ab2586fd864497297e575e6f3bc601c0883c30df5f4dd2d24f665424"));
        return 0;
    }
    check_result_t r = check_x25519();
    CHECK(r.run == 14U && r.failed == 0U);
    test_wycheproof(argv[1]);
    test_trng_failure();
    return 0;
}
