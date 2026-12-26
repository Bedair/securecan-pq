/* Mutually authenticated ML-KEM-768 handshake (docs/spec.md). Node A starts it, node B answers.
 *
 *   HELLO     A -> B  nonce_A                         33 bytes with the type byte
 *   CT_A      B -> A  Encaps(ek_A), nonce_B         1121
 *   CT_B      A -> B  Encaps(ek_B)                  1089
 *   CONFIRM_A A -> B  CMAC(K, 'A' || H)                9
 *   CONFIRM_B B -> A  CMAC(K, 'B' || H)                9
 *
 *   H = SHA-256(HELLO || CT_A || CT_B), the messages as sent, type bytes included
 *   K = HKDF-SHA-256(salt = nonce_A || nonce_B, IKM = ss_1 || ss_2, info = "SecureCAN-PQ v1" || H)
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
 * Main loop only. A step can take over 20 ms (ML-KEM) and needs about 22 KB of stack. */
#ifndef HANDSHAKE_H
#define HANDSHAKE_H

#include <stdbool.h>
#include <stdint.h>

#include "cmac_hw.h"
#include "isotp.h"
#include "kdf.h"
#include "mlkem.h"

#define HS_NONCE_BYTES 32U
#define HS_TAG_BYTES   8U
#define HS_RETRY_US    1000000U /* From one attempt of node A to the next; also each attempt's limit */

#define HS_SWITCH_US   50000U   /* Node A: how long hs_peer_switching() may last */

#define HS_REQUEST_US       1000000U  /* Node B: from one REQUEST to the next */
#define HS_REQUEST_GAP_US   2000000U  /* Node A: least time between two answers; doubles on repeats */
#define HS_REQUEST_MAX_US   32000000U /* ... up to this */
#define HS_REQUEST_QUIET_US 10000000U /* Without a REQUEST for this long, the gap starts anew */

#define HS_HELLO_LEN   (1U + HS_NONCE_BYTES)
#define HS_CT_A_LEN    (1U + MLKEM_CT_BYTES + HS_NONCE_BYTES)
#define HS_CT_B_LEN    (1U + MLKEM_CT_BYTES)
#define HS_CONFIRM_LEN (1U + HS_TAG_BYTES)

enum { /* Type byte */
    HS_MSG_NONE = 0,
    HS_MSG_HELLO = 1,
    HS_MSG_CT_A = 2,
    HS_MSG_CT_B = 3,
    HS_MSG_CONFIRM_A = 4,
    HS_MSG_CONFIRM_B = 5,
    HS_MSG_REQUEST = 6
};

typedef enum {
    HS_OK,
    HS_TIMEOUT,     /* An answer is missing */
    HS_BAD_CONFIRM, /* The peer has another session key: wrong static key, or a changed message */
    HS_ERR_TRNG,    /* No random numbers */
    HS_ERR_KEY,     /* A static key is damaged */
    HS_ERR_CRYPTO,  /* The hash or AES hardware, or the ML-KEM library, failed */
    HS_ERR_SEND,    /* ISO-TP could not send a message */
    HS_INTERRUPTED  /* Node B: a new HELLO arrived before the handshake was complete */
} hs_result_t;

typedef struct {
    bool initiator;           /* Node A */
    const uint8_t *own_dk;    /* MLKEM_DK_BYTES; must stay valid */
    const uint8_t *peer_ek;   /* MLKEM_EK_BYTES; must stay valid */
    isotp_t *tp;              /* Used by the handshake alone */
    uint32_t (*cycles)(void); /* Free-running counter for the measurements */
} hs_config_t;

/* One finished attempt. Steps that were not reached are 0. */
typedef struct {
    hs_result_t result;
    uint32_t session;       /* Number of confirmed handshakes so far */
    uint32_t attempts;      /* Since the last confirmed one, this one included */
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
    uint8_t hello[HS_HELLO_LEN];
    uint8_t ct_a[HS_CT_A_LEN];
    uint8_t ct_b[HS_CT_B_LEN];
    uint8_t ss_1[MLKEM_SS_BYTES]; /* Node B: kept from CT_A until CT_B */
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

/* Node B then waits for a HELLO; node A does nothing before hs_start(). */
void hs_init(hs_t *hs, const hs_config_t *config);

/* Node A: starts a handshake, now. The session stays until the new one is confirmed. False on
 * node B. */
bool hs_start(hs_t *hs, uint32_t now_us);

/* Drops the session and all secrets, and stops. */
void hs_stop(hs_t *hs);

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

/* Node A: CONFIRM_A is out and CONFIRM_B not here yet, so node B changes over about now. Send no
 * application frame then: a node B that has restarted no longer has the old key, and would take the
 * frame for a forged one. Ends after HS_SWITCH_US even without an answer: node B may have kept the old
 * session, and that one must go on. */
bool hs_peer_switching(const hs_t *hs, uint32_t now_us);

/* Node A: HELLO, CT_B or CONFIRM_A as last sent. All of them are public. */
const uint8_t *hs_sent_message(const hs_t *hs, uint8_t type, size_t *len);

/* Takes the report of the latest finished attempt. False if there is no new one. */
bool hs_take_report(hs_t *hs, hs_report_t *report);

/* "CONFIRMED", "TIMEOUT", ... */
const char *hs_result_name(hs_result_t result);

#endif
