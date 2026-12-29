/* Rotation of the nodes' static keys while the link runs (docs/spec.md, "Key rotation").
 *
 * The node whose keys change makes the new pairs itself; its private keys never leave it. The PC signs the
 * public keys with LMS. Both nodes check that certificate, run a handshake with the new keys, and only then
 * store them. Until then the old keys stay in flash and the old session stays in use.
 *
 *   ROTATE   A -> B  node, version                                  starts it; the node may be A itself
 *   KEYS     B -> A  node, version, ek, S                           node B's new public keys, for the PC
 *   CERT     A -> B  node, version, ek, S, HSS signature            from the PC
 *   RESULT   B -> A  node, version, code                            node B's verdict on ROTATE or CERT
 *   SETTLED  both    versions, ask                                  "the set of this session is in my flash"
 *   USE      A -> B  versions                                       before HELLO, see handshake.h
 *
 * All but CERT and USE end with 8 bytes of CMAC under the session key. Versions are 4 bytes, little-endian.
 *
 * After the commit a node holds two sets, the old one too. It gives up the one that the session does not use
 * when the peer has said SETTLED: a power loss can therefore never leave the nodes without a common set. A node
 * that starts with two sets begins with the newer one and changes over when a handshake fails.
 *
 * Main loop only. Call rot_poll() in every pass; it never takes longer than one step of a handshake. */
#ifndef ROTATE_H
#define ROTATE_H

#include <stdbool.h>
#include <stdint.h>

#include "handshake.h"
#include "isotp.h"
#include "lms.h"
#include "nvm.h"

#define ROT_PUBLIC_BYTES (MLKEM_EK_BYTES + X25519_BYTES)
#define ROT_CERT_BYTES   (1U + 4U + ROT_PUBLIC_BYTES + LMS_HSS_H15_W8_BYTES)

#define ROT_HASHES_PER_POLL 256U
#define ROT_HANDSHAKES      3U        /* Tries with the new keys */
#define ROT_KEYS_US         2000000U  /* Node A: until KEYS */
#define ROT_CERT_US         30000000U /* Until the certificate */
#define ROT_RESULT_US       3000000U  /* Node A: from its own verdict to node B's */
#define ROT_READY_US        6000000U  /* Node B: from its verdict to the new session */
#define ROT_SETTLE_US       300000U   /* Between two SETTLED while two sets are held */
#define ROT_CLI_US          5000000U  /* Between two parts of a certificate from the PC */

typedef enum {
    ROT_OK,
    /* Why a certificate is rejected; counted */
    ROT_BAD_LENGTH,
    ROT_WRONG_NODE,
    ROT_OLD_VERSION,   /* Not higher than the stored one */
    ROT_BAD_SIGNATURE,
    ROT_NO_ROTATION,   /* Genuine, but not the one that is waited for */
    ROT_WRONG_KEYS,    /* Genuine, but not the keys that were made */
    ROT_NO_ANCHOR,
    ROT_HARDWARE,      /* Flash, hash, TRNG or ML-KEM failed */
    /* Why a rotation ends */
    ROT_BUSY,
    ROT_NO_SESSION,
    ROT_TIMEOUT,
    ROT_NOT_CONFIRMED, /* No handshake succeeded with the new keys */
    ROT_INTERRUPTED,   /* The session changed, or a new rotation began */
    ROT_CODES
} rot_code_t;

typedef struct { /* What happened. Times are 0 until known. */
    const char *state; /* "KEYS", "CERT", "COMMITTED", "SETTLED", "FAILED" */
    rot_code_t code;
    char node;         /* Whose keys; for CERT as the certificate says */
    uint32_t version;
    uint32_t keygen_cycles; /* ML-KEM and X25519 key pairs */
    uint32_t verify_cycles; /* LMS check, computing time alone */
    uint32_t verify_us;     /* From its start to its end */
    uint32_t commit_us;     /* Session confirmed to set stored */
    uint32_t total_us;      /* Since the start of the rotation on this node */
} rot_event_t;

typedef struct {
    char node; /* 'A' or 'B' */
    hs_t *hs;
    isotp_t *tp;
    lms_hash_t hash;
    uint32_t (*cycles)(void);
    void (*event)(const rot_event_t *event);
} rot_config_t;

typedef struct {
    bool ok;
    const char *state;
    uint32_t received;
} rot_answer_t;

typedef struct { /* Private */
    rot_config_t config;
    nvm_sets_t sets;
    const nvm_record_t *active;      /* For the next handshake: one of sets, or &pending */
    const nvm_record_t *session_set; /* The one the session was made with, or NULL */
    enum {
        ROT_IDLE,
        ROT_MAKE_MLKEM,
        ROT_MAKE_X25519,
        ROT_WAIT_KEYS,
        ROT_WAIT_CERT,
        ROT_WAIT_RESULT,
        ROT_READY,
        ROT_COMMIT
    } phase;
    char target;
    uint32_t version;
    uint32_t since; /* Start of the phase */
    uint32_t started;
    uint32_t tries;
    bool peer_ok;
    bool trying;    /* Node A: the first handshake with the new keys has been started */
    nvm_record_t pending; /* New set; secret */
    nvm_writer_t writer;
    uint8_t public_keys[ROT_PUBLIC_BYTES]; /* The new ones: ek, S */
    bool public_known;
    uint32_t public_sent; /* Of these, given to rot_take_public() */
    uint32_t to_send;     /* One bit per message */
    rot_code_t result;    /* For RESULT */
    char result_node;
    uint32_t result_version;
    uint32_t settled_at;
    bool settled_sent;
    enum { CERT_NONE, CERT_RECEIVING, CERT_FORWARD, CERT_CHECKING } cert_state;
    uint8_t cert[1U + ROT_CERT_BYTES]; /* With the type byte */
    uint32_t cert_received;
    uint32_t cert_since;
    lms_verify_t check;
    rot_event_t times;
    uint8_t work[16U + 1U + 1U + 1U + 4U + ROT_PUBLIC_BYTES + HS_TAG_BYTES]; /* Domain, sender, message */
    uint32_t verdicts[ROT_CODES];
} rot_t;

/* The handshake must have been initialised, without keys. */
void rot_init(rot_t *rot, const rot_config_t *config);

/* Reads the key slots, drops any rotation, and gives the handshake its keys. */
nvm_status_t rot_load(rot_t *rot, uint32_t now_us);

/* The slot in use is still intact. */
nvm_status_t rot_check(const rot_t *rot);

/* Node A: starts a rotation of node 'A' or 'B'. ROT_OK if it is under way. */
rot_code_t rot_start(rot_t *rot, char target, uint32_t version, uint32_t now_us);

/* Node A: a certificate from the PC. args: "BEGIN", "DATA <offset> <hex>", "COMMIT <sha256 hex>". It goes on to
 * node B at once, whatever node A thinks of it: node A also plays the attacker. */
rot_answer_t rot_cert_command(rot_t *rot, const char *args, uint32_t now_us);

/* Node A: the next piece of the new public keys for the PC, at most max bytes. False if there is none. */
bool rot_take_public(rot_t *rot, uint32_t max, uint32_t *offset, const uint8_t **data, uint32_t *len);

/* A received ISO-TP message. False if its type belongs to the handshake; then nothing happens. The caller
 * releases it. */
bool rot_receive(rot_t *rot, const uint8_t *msg, size_t len, uint32_t now_us);

/* After hs_session_number() has changed, before anything is sent under the new session. */
void rot_session_changed(rot_t *rot, uint32_t now_us);

/* Each finished handshake attempt. */
void rot_handshake_result(rot_t *rot, hs_result_t result, uint32_t now_us);

void rot_poll(rot_t *rot, uint32_t now_us);

/* A rotation is under way: do not rekey for other reasons. */
bool rot_busy(const rot_t *rot);

/* Versions of node A's and node B's keys in use for handshakes; 0 without keys. */
void rot_versions(const rot_t *rot, uint32_t versions[2]);

/* 0, 1 or 2 valid sets in flash. */
uint32_t rot_set_count(const rot_t *rot);

/* Certificates with this verdict since the last reset. */
uint32_t rot_verdicts(const rot_t *rot, rot_code_t code);
void rot_reset_counters(rot_t *rot);

/* "OK", "BAD_SIGNATURE", ... */
const char *rot_code_name(rot_code_t code);

#endif
