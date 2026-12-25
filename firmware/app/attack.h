/* The attacker inside node A (docs/spec.md). It adds frames to the bus while node A's own traffic goes
 * on. It knows only what anyone on the bus could have recorded, never a session key. */
#ifndef ATTACK_H
#define ATTACK_H

#include <stdbool.h>
#include <stdint.h>

#include "handshake.h"
#include "isotp.h"

#define ATTACK_PERIOD_FRAMES 5U /* One attack frame per 5 normal ones: 10 Hz */

typedef enum {
    ATTACK_NONE,
    ATTACK_SPOOF,     /* Speed 1000 and brake, tag made with a random key */
    ATTACK_REPLAY,    /* The valid frame that was the latest when the mode was entered */
    ATTACK_TAMPER,    /* The latest valid frame, changed to speed 1000 and brake */
    ATTACK_HS_REPLAY, /* Handshake and frames of the previous session, again and again */
    ATTACK_COUNT
} attack_mode_t;

/* False if the TRNG fails; then no attack runs. */
bool attack_set_mode(attack_mode_t mode);
attack_mode_t attack_mode(void);

/* "NORMAL", "SPOOF", ... */
const char *attack_name(attack_mode_t mode);

/* Recording: a new session, and every valid frame node A sends. */
void attack_new_session(const hs_t *hs);
void attack_record_frame(const uint8_t *frame);

/* Call right after every normal frame; sends what is due. Directly behind a normal frame the attack
 * works longest: until the next one, 20 ms later. next_counter is the freshness counter to forge.
 * Returns true if a previous session is needed first: the caller rekeys. */
bool attack_poll(const hs_t *hs, isotp_t *tp, uint32_t next_counter);

uint32_t attack_frames_sent(void);     /* On 0x100 */
uint32_t attack_handshakes_sent(void); /* Complete replays of HELLO, CT_B and CONFIRM_A */
void attack_reset_counters(void);

#endif
