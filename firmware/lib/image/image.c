#include "image.h"

#include <string.h>

#include "anchor.h"

#define MARKS_AT   0x700U
#define MARK_BYTES 16U

static const uint8_t DOMAIN[18] = {'S', 'e', 'c', 'u', 'r', 'e', 'C', 'A', 'N',
                                   '-', 'P', 'Q', ' ', 'f', 'w', ' ', 'v', '1'};
static const uint8_t MARKS[4][MARK_BYTES] = {
    {'S', 'e', 'c', 'u', 'r', 'e', 'C', 'A', 'N', ' ', 'c', 'o', 'm', 'p', 'l', '1'},
    {'S', 'e', 'c', 'u', 'r', 'e', 'C', 'A', 'N', ' ', 'a', 'c', 't', 'i', 'v', '1'},
    {'S', 'e', 'c', 'u', 'r', 'e', 'C', 'A', 'N', ' ', 's', 't', 'a', 'r', 't', '1'},
    {'S', 'e', 'c', 'u', 'r', 'e', 'C', 'A', 'N', ' ', 'c', 'o', 'n', 'f', 'i', '1'}};

_Static_assert(sizeof(image_manifest_t) == 68U && offsetof(image_manifest_t, hardware) == 20U, "no padding");
_Static_assert(sizeof(image_header_t) % 16U == 0U && sizeof(image_header_t) <= MARKS_AT,
               "written 16 bytes at a time, below the marks");

const char *image_code_name(image_code_t code)
{
    static const char *const NAMES[IMAGE_CODES] = {
        "OK",          "BAD_LENGTH",    "BAD_MANIFEST", "WRONG_NODE", "WRONG_HARDWARE", "ROLLBACK",
        "OLD_VERSION", "BAD_SIGNATURE", "BAD_IMAGE",    "NO_ANCHOR",  "FAILED",         "SEQUENCE",
        "BAD_BLOCK",   "NOT_STANDSTILL", "TRIAL",       "BUSY",       "NO_SESSION",     "TIMEOUT"};

    return code < IMAGE_CODES ? NAMES[code] : "?";
}

image_code_t image_judge(const image_manifest_t *m, char node, uint32_t least_security, uint32_t above_version)
{
    if (memcmp(m->domain, DOMAIN, sizeof DOMAIN) != 0 || m->format != IMAGE_FORMAT) {
        return IMAGE_BAD_MANIFEST;
    }
    if (m->node != node) {
        return IMAGE_WRONG_NODE;
    }
    if (m->hardware != IMAGE_HARDWARE) {
        return IMAGE_WRONG_HARDWARE;
    }
    if (m->security < least_security) {
        return IMAGE_ROLLBACK;
    }
    if (m->version <= above_version) {
        return IMAGE_OLD_VERSION;
    }
    if (m->size == 0U || m->size > IMAGE_MAX_BYTES || m->size % 16U != 0U) {
        return IMAGE_BAD_MANIFEST;
    }
    return IMAGE_OK;
}

const uint8_t *image_anchor(void)
{
    const anchor_t *anchor = image_port_anchor();

    return image_port_damaged(anchor, sizeof *anchor) ? NULL : anchor_key(anchor, ANCHOR_FIRMWARE);
}

void image_begin_check(lms_verify_t *v, lms_hash_t hash, const uint8_t *anchor, const image_manifest_t *manifest,
                       uint8_t signature[LMS_HSS_H15_W8_BYTES])
{
    const kdf_part_t signed_part = {manifest, sizeof *manifest};

    lms_hss_begin(v, hash, anchor, &signed_part, 1U, signature, LMS_HSS_H15_W8_BYTES);
}

image_code_t image_check_content(image_bank_t bank, const image_manifest_t *manifest)
{
    const kdf_part_t part = {image_port_slot(bank) + IMAGE_AT, manifest->size};
    uint8_t digest[KDF_HASH_BYTES];

    if (image_port_damaged(part.data, part.len)) {
        return IMAGE_BAD_IMAGE;
    }
    if (!kdf_sha256(&part, 1U, digest)) {
        return IMAGE_FAILED;
    }
    return memcmp(digest, manifest->sha256, sizeof digest) == 0 ? IMAGE_OK : IMAGE_BAD_IMAGE;
}

const image_header_t *image_header(image_bank_t bank)
{
    return (const image_header_t *)image_port_slot(bank);
}

/* --- Marks --- */

static bool blank(const uint8_t *place)
{
    uint8_t all = 0xFFU;

    for (uint32_t i = 0; i < MARK_BYTES; i++) {
        all &= place[i];
    }
    return all == 0xFFU;
}

image_mark_state_t image_mark(image_bank_t bank, image_mark_t mark)
{
    const uint8_t *place = image_port_slot(bank) + MARKS_AT + MARK_BYTES * (uint32_t)mark;

    if (image_port_damaged(place, MARK_BYTES)) {
        return IMAGE_SPOILT;
    }
    if (memcmp(place, MARKS[mark], MARK_BYTES) == 0) {
        return IMAGE_SET;
    }
    return blank(place) ? IMAGE_BLANK : IMAGE_SPOILT;
}

bool image_set_mark(image_bank_t bank, image_mark_t mark)
{
    static uint32_t aligned[MARK_BYTES / 4U];

    memcpy(aligned, MARKS[mark], MARK_BYTES);
    return image_mark(bank, mark) == IMAGE_BLANK &&
           image_port_write(bank, MARKS_AT + MARK_BYTES * (uint32_t)mark, aligned, MARK_BYTES) &&
           image_mark(bank, mark) == IMAGE_SET;
}

/* --- Security versions --- */

typedef struct {
    uint32_t magic;
    uint32_t version;
    uint32_t inverted;
    uint32_t zero;
} entry_t;

#define ENTRY_MAGIC 0x56514353U /* "SCQV" */
#define ENTRIES     (IMAGE_PORT_PAGE / sizeof(entry_t))

_Static_assert(sizeof(entry_t) == MARK_BYTES, "one write");

/* Highest version in a page, and its first free place (ENTRIES if there is none). */
static uint32_t scan(image_bank_t bank, uint32_t *free_at)
{
    const entry_t *log = (const entry_t *)image_port_log(bank);
    uint32_t highest = 0;

    *free_at = ENTRIES;
    for (uint32_t i = 0; i < ENTRIES; i++) {
        if (image_port_damaged(&log[i], sizeof log[i])) {
            continue; /* A write that was cut off */
        }
        if (log[i].magic == ENTRY_MAGIC && log[i].version == ~log[i].inverted) {
            highest = log[i].version > highest ? log[i].version : highest;
        } else if (*free_at == ENTRIES && blank((const uint8_t *)&log[i])) {
            *free_at = i;
        }
    }
    return highest;
}

uint32_t image_logged_security(image_bank_t bank)
{
    uint32_t unused;

    return scan(bank, &unused);
}

uint32_t image_least_security(void)
{
    uint32_t a = image_logged_security(IMAGE_RUNNING);
    uint32_t b = image_logged_security(IMAGE_OTHER);

    return a > b ? a : b;
}

/* Brings one bank up to the version. */
static bool log_version(image_bank_t bank, uint32_t version)
{
    const entry_t entry = {.magic = ENTRY_MAGIC, .version = version, .inverted = ~version, .zero = 0};
    uint32_t place;
    uint32_t highest = scan(bank, &place);

    if (highest >= version) {
        return true;
    }
    if (place == ENTRIES) {
        /* Full. It may go only while the other bank keeps the limit. */
        if (image_logged_security(bank == IMAGE_OTHER ? IMAGE_RUNNING : IMAGE_OTHER) < highest ||
            !image_port_erase_log(bank)) {
            return false;
        }
        place = 0;
    }
    return image_port_write_log(bank, place * (uint32_t)sizeof entry, &entry, sizeof entry) &&
           image_logged_security(bank) == version;
}

static bool log_in_both(uint32_t version)
{
    bool other = log_version(IMAGE_OTHER, version); /* First: this one does not hold up the program */
    bool running = log_version(IMAGE_RUNNING, version);

    return other && running;
}

bool image_level_security(void)
{
    return log_in_both(image_least_security());
}

bool image_raise_security(uint32_t version)
{
    /* Level first: then either page may be erased if it is full. */
    return image_level_security() && (version <= image_least_security() || log_in_both(version));
}
