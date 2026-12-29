/* The node's static ML-KEM and X25519 keys, in flash page slots, and the trust anchor.
 *
 * A key set is written completely, checked, and only then marked valid, so a power loss can leave a damaged
 * slot but never a wrong set. During a key rotation two slots hold a valid set for a short time; otherwise
 * one does. Written by the PROV command and by lib/rotate.
 *
 * The pages are readable through the debug port until readout protection is on. */
#ifndef NVM_H
#define NVM_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "kdf.h"
#include "lms.h"
#include "mlkem.h"
#include "x25519.h"

typedef struct {
    uint8_t own_dk[MLKEM_DK_BYTES];
    uint8_t peer_ek[MLKEM_EK_BYTES];
    uint8_t own_x[X25519_BYTES];  /* Private key */
    uint8_t peer_x[X25519_BYTES]; /* Public key */
} nvm_keys_t;

typedef struct { /* Exactly what a slot holds; a multiple of 16 bytes */
    uint32_t magic;
    uint8_t layout;
    char node; /* 'A' or 'B' */
    uint8_t reserved[2];
    uint32_t versions[2]; /* Of node A's and of node B's keys */
    nvm_keys_t keys;
    uint8_t checksum[KDF_HASH_BYTES]; /* SHA-256 of everything above */
    uint8_t mark[16];                 /* Written last, on its own */
} nvm_record_t;

typedef enum {
    NVM_OK,
    NVM_EMPTY,
    NVM_CORRUPT,
    NVM_WRONG_NODE, /* Intact, but written for the other node */
    NVM_FAILED,     /* The flash or the hash hardware failed */
    NVM_OLD,        /* An older layout: provision both nodes again */
    NVM_BUSY        /* Only from nvm_write_step(): call it again */
} nvm_status_t;

typedef struct {
    const nvm_record_t *best;  /* The valid set with the highest versions, or NULL */
    const nvm_record_t *other; /* A second valid set, or NULL */
} nvm_sets_t;

/* Finds the valid sets. NVM_OK if there is one, else the reason. */
nvm_status_t nvm_load(char node, nvm_sets_t *sets);

/* Checks one slot again. */
nvm_status_t nvm_check(char node, const nvm_record_t *slot);

/* If a valid set exists, erases every slot that holds only the remains of an interrupted write or erase, or a
 * set older than the two that nvm_load() finds: they may contain private keys. */
void nvm_tidy(char node);

/* Erases a slot and checks it. */
bool nvm_erase(const nvm_record_t *slot);

/* Rotations always raise one version, so the sum orders the sets. */
uint64_t nvm_age(const nvm_record_t *record);

/* Writes record into the first slot that keep does not occupy. The caller has filled in versions and
 * keys, keeps record until the end, and clears it afterwards. Each step takes a few milliseconds. */
typedef struct {
    nvm_record_t *record;
    uint32_t slot;
    uint32_t written;
    enum { NVM_ERASE, NVM_WRITE, NVM_MARK } next;
} nvm_writer_t;

void nvm_write_begin(nvm_writer_t *writer, char node, nvm_record_t *record, const nvm_record_t *keep);
/* NVM_BUSY, then NVM_OK with *stored set to the new slot, or NVM_FAILED. */
nvm_status_t nvm_write_step(nvm_writer_t *writer, const nvm_record_t **stored);

/* "OK", "EMPTY", ... */
const char *nvm_status_name(nvm_status_t status);

/* The LMS public key that signs key certificates, or NULL; see anchor_key(). */
const uint8_t *nvm_load_anchor(void);

#endif
