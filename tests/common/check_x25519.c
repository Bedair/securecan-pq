/* X25519 against RFC 7748, sections 5.2 and 6.1. Copied from the RFC. */
#include <string.h>

#include "crypto_checks.h"
#include "x25519.h"

static const uint8_t BASE[32] = {9};

static void from_hex(const char *hex, uint8_t out[32])
{
    for (size_t i = 0; i < 32U; i++) {
        uint8_t byte = 0;

        for (size_t k = 0; k < 2U; k++) {
            char c = hex[2U * i + k];
            byte = (uint8_t)((byte << 4) | (uint8_t)(c <= '9' ? c - '0' : c - 'a' + 10));
        }
        out[i] = byte;
    }
}

static bool matches(const char *scalar, const char *u, const char *expected)
{
    uint8_t k[32];
    uint8_t p[32];
    uint8_t want[32];
    uint8_t got[32];

    from_hex(scalar, k);
    if (u != NULL) {
        from_hex(u, p);
    } else {
        memcpy(p, BASE, sizeof p);
    }
    from_hex(expected, want);
    return x25519_shared(got, k, p) && memcmp(got, want, sizeof got) == 0;
}

check_result_t check_x25519(void)
{
    static const char A_SECRET[] = "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a";
    static const char A_PUBLIC[] = "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a";
    static const char B_SECRET[] = "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb";
    static const char B_PUBLIC[] = "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f";
    static const char SHARED[] = "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742";
    check_result_t r = {0};
    uint8_t secret[2][32];
    uint8_t public_key[2][32];
    uint8_t shared[2][32];

    /* Section 5.2 */
    check_add(&r, matches("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4",
                          "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c",
                          "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552"));
    check_add(&r, matches("4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d",
                          "e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493",
                          "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957"));
    check_add(&r, check_x25519_iterated(
                      1, "422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079"));
    check_add(&r, check_x25519_iterated(
                      1000, "684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51"));

    /* Section 6.1 */
    check_add(&r, matches(A_SECRET, NULL, A_PUBLIC));
    check_add(&r, matches(B_SECRET, NULL, B_PUBLIC));
    check_add(&r, matches(A_SECRET, B_PUBLIC, SHARED));
    check_add(&r, matches(B_SECRET, A_PUBLIC, SHARED));

    /* Own key pairs: they fit each other, and are new each time. */
    for (size_t i = 0; i < 2U; i++) {
        uint8_t again[32];

        check_add(&r, x25519_keypair(secret[i], public_key[i]) &&
                          x25519_shared(again, secret[i], BASE) &&
                          memcmp(again, public_key[i], sizeof again) == 0);
    }
    check_add(&r, memcmp(secret[0], secret[1], 32U) != 0);
    check_add(&r, x25519_shared(shared[0], secret[0], public_key[1]) &&
                      x25519_shared(shared[1], secret[1], public_key[0]) &&
                      memcmp(shared[0], shared[1], 32U) == 0);

    /* The all-zero output of section 6.1: u = 0 and u = 1 have a low order. */
    for (uint8_t u = 0; u < 2U; u++) {
        const uint8_t low[32] = {u};

        check_add(&r, !x25519_shared(shared[0], secret[0], low));
    }
    return r;
}

/* The second kind of test vector in section 5.2. */
bool check_x25519_iterated(uint32_t iterations, const char *expected)
{
    uint8_t k[32] = {9};
    uint8_t u[32] = {9};
    uint8_t want[32];

    for (uint32_t i = 0; i < iterations; i++) {
        uint8_t next[32];

        if (!x25519_shared(next, k, u)) {
            return false;
        }
        memcpy(u, k, sizeof u);
        memcpy(k, next, sizeof k);
    }
    from_hex(expected, want);
    return memcmp(k, want, sizeof k) == 0;
}
