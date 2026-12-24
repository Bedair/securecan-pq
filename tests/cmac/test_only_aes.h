/* Controls of the fake AES block. */
#ifndef TEST_ONLY_AES_H
#define TEST_ONLY_AES_H

#include <stdbool.h>
#include <stdint.h>

extern bool test_only_aes_key_loaded;
extern uint32_t test_only_aes_blocks_until_fault; /* UINT32_MAX: no fault */

#endif
