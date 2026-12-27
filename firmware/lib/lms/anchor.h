/* An LMS public key stored as a trust anchor. The PC tools write it through the ST-LINK; nothing in the firmware
 * can. */
#ifndef ANCHOR_H
#define ANCHOR_H

#include <stdint.h>

#include "lms.h"

#define ANCHOR_CERT     0x41514353U /* "SCQA" in memory: signs key certificates */
#define ANCHOR_FIRMWARE 0x46514353U /* "SCQF": signs firmware */

typedef struct {
    uint32_t magic;
    uint8_t key[LMS_HSS_KEY_BYTES];
    uint8_t checksum[KDF_HASH_BYTES]; /* SHA-256 of everything above */
} anchor_t;

/* The key (LMS_HSS_KEY_BYTES), or NULL if the place is empty, damaged, for the other purpose, or not for one
 * level of LMS_SHA256_M32_H15 with LMOTS_SHA256_N32_W8. The caller makes sure that it can be read. */
const uint8_t *anchor_key(const anchor_t *anchor, uint32_t magic);

#endif
