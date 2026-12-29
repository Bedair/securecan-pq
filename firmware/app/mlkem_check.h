/* One ML-KEM test vector as one request, made by tools/mlkem_vectors.py: a letter, then a payload of fixed length.
 * The board (mlkem_main.c) and the PC (tests/mlkem/test_mlkem_vectors.c) check them with the same code.
 *
 *   K  d || z (64), ek, dk         key generation gives these keys
 *   E  ek, m (32), ct, ss          encapsulation gives this result
 *   D  dk, ct, ss                  decapsulation gives this result
 *   C  d || z, flag, ek, ct, ss    the generated key decapsulates to this result, and is ek if the flag is 1
 *   P  ek, flag   S  dk, flag      the key check accepts the key (1) or refuses it (0)
 *
 * The vectors are public. */
#ifndef MLKEM_CHECK_H
#define MLKEM_CHECK_H

#include <stdbool.h>
#include <stdint.h>

#include "mlkem.h"

#define MLKEM_CHECK_SEED_BYTES 64U
#define MLKEM_CHECK_MAX_BYTES  (MLKEM_CHECK_SEED_BYTES + MLKEM_EK_BYTES + MLKEM_DK_BYTES)

typedef struct {
    const char *name;
    mlkem_status_t (*keypair)(uint8_t *ek, uint8_t *dk);
    mlkem_status_t (*encaps)(uint8_t *ct, uint8_t *ss, const uint8_t *ek);
    mlkem_status_t (*decaps)(uint8_t *ss, const uint8_t *ct, const uint8_t *dk);
    int (*keypair_derand)(uint8_t *pk, uint8_t *sk, const uint8_t *coins);
    int (*enc_derand)(uint8_t *ct, uint8_t *ss, const uint8_t *pk, const uint8_t *coins);
    int (*dec)(uint8_t *ss, const uint8_t *ct, const uint8_t *sk);
    int (*check_pk)(const uint8_t *pk);
    int (*check_sk)(const uint8_t *sk);
} mlkem_backend_t;

typedef struct {
    uint8_t ek[MLKEM_EK_BYTES];
    uint8_t dk[MLKEM_DK_BYTES];
    uint8_t ct[MLKEM_CT_BYTES];
    uint8_t ss[MLKEM_SS_BYTES];
    uint8_t ss2[MLKEM_SS_BYTES];
} mlkem_work_t;

/* The length of the payload; 0: no such request. */
uint32_t mlkem_check_bytes(uint8_t op);

/* Does the backend give the result in the request? */
bool mlkem_check(const mlkem_backend_t *b, mlkem_work_t *w, uint8_t op, const uint8_t *p);

#endif
