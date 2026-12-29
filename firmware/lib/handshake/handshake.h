/* Mutually authenticated hybrid X25519 + ML-KEM-768 handshake, protocol v2 (docs/spec.md). Node A
 * starts it, node B answers.
 *
 *   HELLO     A -> B  nonce_A, X_A                    49 bytes with the type byte
 *   CT_A      B -> A  Encaps(ek_A), nonce_B, X_B    1153
 *   CT_B      A -> B  Encaps(ek_B)                  1089
 *   CONFIRM_A A -> B  CMAC(K, 'A' || H)                9
 *   CONFIRM_B B -> A  CMAC(K, 'B' || H)                9
 *
 *   H = SHA-256(HELLO || CT_A || CT_B), the messages as sent, type bytes included
 *   K = HKDF-SHA-256(salt = nonce_A || nonce_B, IKM = ss_1 || ss_2 || ss_e || ss_s,
 *                    info = "SecureCAN-PQ v2" || H)
 *
 *   ss_1, ss_2  ML-KEM-768, to node A's and to node B's static key
 *   ss_e        X25519 of the two ephemeral keys, new in every handshake
 *   ss_s        X25519 of the two static keys: always the same, so it is computed once, in hs_init()
 *
 * The ephemeral key pair for the next handshake is made ahead by hs_idle_work(). Each pair is used once.
 *
 * K stays secret if either ML-KEM-768 or X25519 is broken. An all-zero X25519 output ends the attempt.
 * There is no other version to fall back to: a v1 HELLO has another length and is ignored.
 *
 * B sends CONFIRM_B only after CONFIRM_A was right, so when A has a session, B has it as well.
 *
 * Node A tries again every HS_RETRY_US until a handshake succeeds. Both nodes keep their session until
 * a new one is confirmed. B changes over first; if CONFIRM_B is lost, A stays with the old session, so
 * B must go on accepting that one until it sees the new one in use (lib/secoc does this).
 *
 * While node B has no session, it sends REQUEST (type 6, 1 byte) every HS_REQUEST_US, and node A
 * starts a handshake. REQUEST is not authenticated, so A limits how often it answers.
 *
 * During a key rotation (lib/rotate) a node can hold two sets of static keys. Node A then sends USE before HELLO:
 *
 *   USE       A -> B  versions of node A's and node B's keys   9 bytes
 *
 * It is not part of the handshake proper: lib/rotate takes it on node B, and it is not authenticated. With the
 * wrong set, no handshake confirms.
 *
 * Main loop only. A step can take over 20 ms (ML-KEM) and needs about 22 KB of stack. */
#ifndef HANDSHAKE_H
#define HANDSHAKE_H

#include <stdbool.h>
#include <stdint.h>

#include "cmac_hw.h"
#include "isotp.h"
#include "kdf.h"
#include "mlkem.h"
#include "x25519.h"

#define HS_NONCE_A_BYTES 16U /* So that HELLO with X_A fits one CAN FD frame */
#define HS_NONCE_B_BYTES 32U
#define HS_TAG_BYTES   8U
#define HS_RETRY_US    1000000U /* From one attempt of node A to the next; also each attempt's limit */

#define HS_SWITCH_US   50000U   /* Node A: how long hs_peer_switching() may last */

#define HS_REQUEST_US       1000000U  /* Node B: from one REQUEST to the next */
#define HS_REQUEST_GAP_US   2000000U  /* Node A: least time between two answers; doubles on repeats */
#define HS_REQUEST_MAX_US   32000000U /* ... up to this */
#define HS_REQUEST_QUIET_US 10000000U /* Without a REQUEST for this long, the gap starts anew */

#define HS_HELLO_LEN   (1U + HS_NONCE_A_BYTES + X25519_BYTES)
#define HS_CT_A_LEN    (1U + MLKEM_CT_BYTES + HS_NONCE_B_BYTES + X25519_BYTES)
#define HS_CT_B_LEN    (1U + MLKEM_CT_BYTES)
#define HS_CONFIRM_LEN (1U + HS_TAG_BYTES)
#define HS_USE_LEN     (1U + 4U + 4U)

enum { /* Type byte */
    HS_MSG_NONE = 0,
    HS_MSG_HELLO = 1,
    HS_MSG_CT_A = 2,
    HS_MSG_CT_B = 3,
    HS_MSG_CONFIRM_A = 4,
    HS_MSG_CONFIRM_B = 5,
    HS_MSG_REQUEST = 6,
    HS_MSG_USE = 7 /* And all higher ones: for lib/rotate */
};

typedef enum {
    HS_OK,
    HS_TIMEOUT,     /* An answer is missing */
    HS_BAD_CONFIRM, /* The peer has another session key: wrong static key, or a changed message */
    HS_ERR_TRNG,    /* No random numbers */
    HS_ERR_KEY,     /* A static key is damaged */
    HS_ERR_CRYPTO,  /* The hash or AES hardware, or the ML-KEM library, failed */
    HS_ERR_SEND,    /* ISO-TP could not send a message */
    HS_INTERRUPTED, /* Node B: a new HELLO arrived before the handshake was complete */
    HS_ZERO_SECRET  /* An X25519 key of the peer gives an all-zero secret */
} hs_result_t;

typedef struct { /* The static keys; all must stay valid */
    const uint8_t *own_dk;
    const uint8_t *peer_ek;
    const uint8_t *own_x;
    const uint8_t *peer_x;
} hs_keys_t;

typedef struct {
    bool initiator;           /* Node A */
    const uint8_t *own_dk;    /* MLKEM_DK_BYTES; must stay valid */
    const uint8_t *peer_ek;   /* MLKEM_EK_BYTES; must stay valid */
    const uint8_t *own_x;     /* X25519_BYTES, own static private key; must stay valid */
    const uint8_t *peer_x;    /* X25519_BYTES, the peer's static public key; must stay valid */
    isotp_t *tp;              /* Others may use it while hs_uses_link() is false */
    uint32_t (*cycles)(void); /* Free-running counter for the measurements */
} hs_config_t;

/* One finished attempt. Steps that were not reached are 0. */
typedef struct {
    hs_result_t result;
    uint32_t session;       /* Number of confirmed handshakes so far */
    uint32_t attempts;      /* Since the last confirmed one, this one included */
    uint32_t x25519_cycles; /* ss_e, and the key pair if none was ready */
    bool prepared;          /* The key pair had been made ahead */
    uint32_t encaps_cycles;
    uint32_t decaps_cycles;
    uint32_t kdf_cycles;    /* Transcript hash and HKDF */
    uint32_t send_cycles[3]; /* Own messages, in order: until the last frame has left */
    uint32_t total_us;      /* A: start to CONFIRM_B verified. B: HELLO received to CONFIRM_B sent */
    uint32_t frames;        /* CAN frames sent and received, flow control included */
} hs_report_t;

typedef struct { /* Private */
    hs_config_t config;
    enum { HS_STOPPED, HS_WAITING, HS_RUNNING, HS_DONE } phase;
    uint8_t expected; /* Type of the message the peer has to send next */
    uint8_t to_send;  /* Type of the own message to send next */
    uint8_t sending;  /* Type of the own message being sent */
    uint8_t sent;     /* Own messages sent in this attempt */
    uint32_t started;
    uint32_t frames_before;
    uint32_t send_start;
    uint32_t confirm_sent; /* Node A: when CONFIRM_A was handed over */
    bool announce; /* Node A: send USE before HELLO */
    uint8_t use[HS_USE_LEN];
    uint8_t hello[HS_HELLO_LEN];
    uint8_t ct_a[HS_CT_A_LEN];
    uint8_t ct_b[HS_CT_B_LEN];
    hs_result_t static_result;    /* HS_OK: ss_s is valid; else why there is none */
    uint8_t ss_s[X25519_BYTES];   /* As secret as the static private key */
    const uint8_t *next_own_x;    /* From hs_prepare_keys(); NULL: nothing prepared */
    hs_result_t next_result;
    uint8_t next_ss_s[X25519_BYTES];
    uint8_t x_next[X25519_BYTES]; /* Ephemeral private key made ahead */
    uint8_t x_next_public[X25519_BYTES];
    bool x_next_ready;
    bool x_next_tried;            /* Not again before the next handshake: the TRNG may be broken */
    uint8_t x_own[X25519_BYTES];  /* Node A: ephemeral private key, from HELLO until CT_A */
    uint8_t ss_1[MLKEM_SS_BYTES]; /* Node B: kept from CT_A until CT_B */
    uint8_t ss_e[X25519_BYTES];   /* Node B: the same */
    uint8_t confirm_a[HS_CONFIRM_LEN]; /* Node A: as sent */
    uint8_t transcript_hash[KDF_HASH_BYTES];
    cmac_hw_t pending; /* New key, not confirmed yet */
    cmac_hw_t session; /* Confirmed key */
    uint32_t session_count;
    uint32_t attempts;
    hs_report_t current;
    hs_report_t finished;
    bool report_ready;
    bool requested;            /* Node B: at least one REQUEST sent */
    uint32_t request_sent;     /* Node B: when */
    uint32_t request_seen;     /* Node A: latest REQUEST */
    uint32_t request_answered; /* Node A: latest one answered */
    uint32_t request_gap;      /* Node A: 0 = the next one is answered at once */
} hs_t;

/* Node B then waits for a HELLO; node A does nothing before hs_start(). Takes the time of one X25519
 * operation, unless own_x is NULL: then no handshake can succeed. */
void hs_init(hs_t *hs, const hs_config_t *config);

/* Node A: starts a handshake, now. The session stays until the new one is confirmed. False on
 * node B. */
bool hs_start(hs_t *hs, uint32_t now_us);

/* Drops the session and all secrets, ss_s and the prepared key pair included, and stops. */
void hs_stop(hs_t *hs);

/* The static keys can no longer be trusted: clears ss_s and the prepared key pair. The session goes on, but
 * no new handshake succeeds until hs_init(). */
void hs_forget_static(hs_t *hs);

/* Computes ss_s for keys that hs_set_keys() will get later, from the same place in memory. Takes the time of one
 * X25519 operation. */
void hs_prepare_keys(hs_t *hs, const hs_keys_t *keys);

/* Clears what hs_prepare_keys() made. Needed before other keys come to the same place. */
void hs_forget_prepared(hs_t *hs);

/* Other static keys for all handshakes from now on. The session stays; a handshake under way ends. Takes the
 * time of one X25519 operation, unless the keys were prepared. */
void hs_set_keys(hs_t *hs, const hs_keys_t *keys, uint32_t now_us);

/* The same keys, but at another place in memory. */
void hs_move_keys(hs_t *hs, const hs_keys_t *keys);

/* Node A: send USE with these key versions before each HELLO, or (NULL) do not. */
void hs_announce(hs_t *hs, const uint32_t versions[2]);

/* Makes the key pair for the next handshake, if there is none and no handshake is under way. Call it when
 * the main loop has nothing else to do; it then takes about the time of one X25519 operation. True if it
 * did something. */
bool hs_idle_work(hs_t *hs);

/* Call from the main loop, after received frames have been given to ISO-TP. */
void hs_poll(hs_t *hs, uint32_t now_us);

/* The confirmed session key, or NULL. Without one, no application frame may be sent or accepted. */
const cmac_hw_t *hs_session(const hs_t *hs);

/* Confirmed handshakes since hs_init(). When it changes, hs_session() is a new key. */
uint32_t hs_session_number(const hs_t *hs);

/* Node A: no handshake is running or waiting to be repeated. */
bool hs_idle(const hs_t *hs);

/* An attempt is under way. */
bool hs_running(const hs_t *hs);

/* An attempt is under way, or its last message is still leaving: ISO-TP is not free for anything else. */
bool hs_uses_link(const hs_t *hs);

/* Node A: CONFIRM_A is out and CONFIRM_B not here yet, so node B changes over about now. Send no
 * application frame then: a node B that has restarted no longer has the old key, and would take the
 * frame for a forged one. Ends after HS_SWITCH_US even without an answer: node B may have kept the old
 * session, and that one must go on. */
bool hs_peer_switching(const hs_t *hs, uint32_t now_us);

/* Node A: HELLO, CT_B or CONFIRM_A as last sent. All of them are public. */
const uint8_t *hs_sent_message(const hs_t *hs, uint8_t type, size_t *len);

/* Takes the report of the latest finished attempt. False if there is no new one. Node A does not try again
 * before the report of a failure was taken. */
bool hs_take_report(hs_t *hs, hs_report_t *report);

/* "CONFIRMED", "TIMEOUT", ... */
const char *hs_result_name(hs_result_t result);

#endif
