/* The node's static ML-KEM keys in a dedicated flash page, written by the PROV command.
 *
 * The page is readable through the debug port until readout protection is on (after Phase 5). */
#ifndef NVM_H
#define NVM_H

#include <stddef.h>
#include <stdint.h>

#include "kdf.h"
#include "mlkem.h"

typedef struct {
    uint8_t own_dk[MLKEM_DK_BYTES];
    uint8_t peer_ek[MLKEM_EK_BYTES];
} nvm_keys_t;

typedef struct { /* Exactly what the flash page holds; a multiple of 16 bytes */
    uint32_t magic;
    uint8_t version;
    char node; /* 'A' or 'B' */
    uint8_t reserved[10];
    nvm_keys_t keys;
    uint8_t checksum[KDF_HASH_BYTES]; /* SHA-256 of everything above */
} nvm_record_t;

typedef enum {
    NVM_OK,
    NVM_EMPTY,
    NVM_CORRUPT,
    NVM_WRONG_NODE, /* Intact, but written for the other node */
    NVM_FAILED      /* The flash or the hash hardware failed */
} nvm_status_t;

/* Checks the page. If it returns NVM_OK, *keys points to the keys in flash. */
nvm_status_t nvm_load(char node, const nvm_keys_t **keys);

/* Completes record, whose keys the caller has filled in, and replaces the page with it. The caller
 * clears record afterwards. */
nvm_status_t nvm_store(char node, nvm_record_t *record);

/* "OK", "EMPTY", ... */
const char *nvm_status_name(nvm_status_t status);

#endif
