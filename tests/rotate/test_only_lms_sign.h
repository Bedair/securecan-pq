/* A stand-in for the PC signer, for host tests only. It has a single one-time key and signs everything with it,
 * which would give a real key away. The rest of its tree is made up. */
#ifndef TEST_ONLY_LMS_SIGN_H
#define TEST_ONLY_LMS_SIGN_H

#include <stddef.h>
#include <stdint.h>

#include "lms.h"

void test_only_lms_key(uint8_t key[LMS_HSS_KEY_BYTES]);
void test_only_lms_sign(uint8_t signature[LMS_HSS_H15_W8_BYTES], const uint8_t *msg, size_t len);

#endif
