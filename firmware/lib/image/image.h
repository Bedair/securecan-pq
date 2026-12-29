/* Firmware images in flash: manifest, signature, marks, and the node's log of security versions. Used by the
 * bootloader and by lib/update.
 *
 *   slot + 0       manifest (68), HSS signature (1616), zeros up to IMAGE_HEADER_BYTES
 *   slot + 0x700   four marks of 16 bytes, each written once
 *   slot + 0x2000  the image: vector table, code, data
 *
 * Nothing here is secret. */
#ifndef IMAGE_H
#define IMAGE_H

#include <stdbool.h>
#include <stdint.h>

#include "image_port.h"
#include "kdf.h"
#include "lms.h"

#define IMAGE_HARDWARE  0x05620001U /* NUCLEO-C562RE as wired in this project */
#define IMAGE_FORMAT    1U
#define IMAGE_AT        IMAGE_PORT_PAGE /* In the slot */
#define IMAGE_MAX_BYTES ((IMAGE_PORT_SLOT_PAGES - 1U) * IMAGE_PORT_PAGE)

typedef struct { /* Signed as it stands; numbers are little-endian */
    uint8_t domain[18]; /* "SecureCAN-PQ fw v1" */
    char node;          /* 'A' or 'B' */
    uint8_t format;
    uint32_t hardware;
    uint32_t version;  /* Higher for every image */
    uint32_t security; /* Raised when older images must not run any more */
    uint32_t size;     /* A multiple of 16 */
    uint8_t sha256[KDF_HASH_BYTES];
} image_manifest_t;

typedef struct {
    image_manifest_t manifest;
    uint8_t signature[LMS_HSS_H15_W8_BYTES];
    uint8_t zeros[12];
} image_header_t;

#define IMAGE_SIGNED_BYTES (sizeof(image_manifest_t) + LMS_HSS_H15_W8_BYTES) /* As sent */

typedef enum {
    IMAGE_OK,
    /* Why an image is rejected; counted */
    IMAGE_BAD_LENGTH,
    IMAGE_BAD_MANIFEST,   /* Not a manifest of this format, or an impossible size */
    IMAGE_WRONG_NODE,
    IMAGE_WRONG_HARDWARE,
    IMAGE_ROLLBACK,       /* Security version below the stored one */
    IMAGE_OLD_VERSION,    /* Not higher than the running image */
    IMAGE_BAD_SIGNATURE,
    IMAGE_BAD_IMAGE,      /* SHA-256 differs */
    IMAGE_NO_ANCHOR,
    IMAGE_FAILED,         /* The flash or the hash hardware failed */
    /* Why a request is refused */
    IMAGE_SEQUENCE,       /* Not possible in this state */
    IMAGE_BAD_BLOCK,      /* Wrong block sequence counter */
    IMAGE_NOT_STANDSTILL, /* The brake is not pressed */
    IMAGE_TRIAL,          /* The running image is not confirmed yet */
    IMAGE_BUSY,
    IMAGE_NO_SESSION,
    IMAGE_TIMEOUT,        /* No answer from the node */
    IMAGE_CODES
} image_code_t;

/* "OK", "BAD_SIGNATURE", ... */
const char *image_code_name(image_code_t code);

/* Everything that can be judged without the signature. The version must be above above_version. */
image_code_t image_judge(const image_manifest_t *manifest, char node, uint32_t least_security,
                         uint32_t above_version);

/* The trust anchor's key, or NULL. */
const uint8_t *image_anchor(void);

/* Starts the signature check; go on with lms_step(). signature is a copy: the check overwrites it. */
void image_begin_check(lms_verify_t *v, lms_hash_t hash, const uint8_t *anchor, const image_manifest_t *manifest,
                       uint8_t signature[LMS_HSS_H15_W8_BYTES]);

/* Reads the image in the slot and compares its SHA-256 with the manifest, whose size must have been judged. */
image_code_t image_check_content(image_bank_t bank, const image_manifest_t *manifest);

const image_header_t *image_header(image_bank_t bank);

/* --- Marks --- */

typedef enum {
    IMAGE_COMPLETE,  /* The node has checked the whole image */
    IMAGE_ACTIVATED, /* It may be started once */
    IMAGE_STARTED,   /* The bootloader has done so */
    IMAGE_CONFIRMED  /* The image has had a session: it stays */
} image_mark_t;

typedef enum { IMAGE_BLANK, IMAGE_SET, IMAGE_SPOILT } image_mark_state_t;

image_mark_state_t image_mark(image_bank_t bank, image_mark_t mark);
bool image_set_mark(image_bank_t bank, image_mark_t mark);

/* --- Lowest security version that this node accepts ---
 *
 * Both banks hold it, each in a log of its own, and the higher one counts. They differ only if the power failed
 * between the two writes; image_level_security() at the next start makes them equal again. */

uint32_t image_least_security(void);
uint32_t image_logged_security(image_bank_t bank);
/* Writes the higher version into the bank that lacks it. */
bool image_level_security(void);
/* Into both banks. Never lowers it. */
bool image_raise_security(uint32_t version);

#endif
