/* Vector checks for the crypto modules, run by the host tests and by the on-target test program.
 * Values are only compared, never printed. */
#ifndef CRYPTO_CHECKS_H
#define CRYPTO_CHECKS_H

#include <stdbool.h>
#include <stdint.h>

typedef struct {
    uint32_t run;
    uint32_t failed;
    uint32_t first_failed; /* Number of the first failed check, from 1; 0 if none */
} check_result_t;

static inline void check_add(check_result_t *result, bool ok)
{
    result->run++;
    if (!ok) {
        result->failed++;
        if (result->first_failed == 0U) {
            result->first_failed = result->run;
        }
    }
}

check_result_t check_sha256(void);  /* NIST examples, whole and split at every position */
check_result_t check_hkdf(void);    /* RFC 5869 A.1 to A.3 */
check_result_t check_cmac_hw(void); /* NIST SP 800-38B examples, wrong tags, refused arguments */
check_result_t check_cmac_sw(void); /* The same checks */
check_result_t check_cmac_match(void); /* cmac_hw equals cmac_sw for 0 to 64 bytes, any alignment */
check_result_t check_x25519(void);     /* RFC 7748, own key pairs, all-zero outputs */

/* RFC 7748, section 5.2: X25519 applied so many times to its own output. */
bool check_x25519_iterated(uint32_t iterations, const char *expected);

#endif
