/* Controls of the fake HASH block. */
#ifndef TEST_ONLY_SHA256_H
#define TEST_ONLY_SHA256_H

#include <stdbool.h>

extern bool test_only_hash_fails;        /* Set to make every operation report a fault */
extern bool test_only_hash_holds_secret; /* True until hash_port_clear() */

#endif
