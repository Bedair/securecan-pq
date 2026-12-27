#include "nvm.h"

#include <string.h>

#include "anchor.h"
#include "nvm_port.h"
#include "secmem.h"

#define MAGIC        0x4B514353U /* "SCQK" in memory */
#define LAYOUT       3U          /* 1: without X25519 keys. 2: one slot, without versions */
#define WRITE_BYTES  1024U       /* Per step */

static const uint8_t VALID[16] = {'S', 'e', 'c', 'u', 'r', 'e', 'C', 'A',
                                  'N', ' ', 'v', 'a', 'l', 'i', 'd', '3'};

_Static_assert(sizeof(nvm_record_t) % 16U == 0U, "flash is written 16 bytes at a time");
_Static_assert(offsetof(nvm_record_t, keys) == 16U, "no padding in the header");
_Static_assert(offsetof(nvm_record_t, mark) == 16U + sizeof(nvm_keys_t) + KDF_HASH_BYTES,
               "no padding in the record");
_Static_assert(offsetof(nvm_record_t, mark) % 16U == 0U, "the mark is written on its own");

static bool hash(const void *data, size_t len, uint8_t digest[KDF_HASH_BYTES])
{
    const kdf_part_t part = {data, len};

    return kdf_sha256(&part, 1U, digest);
}

static const nvm_record_t *slot_at(uint32_t slot)
{
    return nvm_port_slot(slot);
}

static uint32_t slot_of(const nvm_record_t *record)
{
    uint32_t slot = 0;

    while (slot < NVM_PORT_SLOTS - 1U && record != slot_at(slot)) {
        slot++;
    }
    return slot;
}

static bool blank(const nvm_record_t *slot)
{
    const uint8_t *bytes = (const uint8_t *)slot;
    uint8_t all = 0xFFU;

    for (size_t i = 0; i < sizeof *slot; i++) {
        all &= bytes[i];
    }
    return all == 0xFFU && !nvm_port_damaged(slot, sizeof *slot);
}

nvm_status_t nvm_check(char node, const nvm_record_t *slot)
{
    uint8_t checksum[KDF_HASH_BYTES];
    nvm_status_t status = NVM_OK;

    if (nvm_port_damaged(slot, sizeof *slot)) {
        return NVM_CORRUPT;
    }
    if (blank(slot)) {
        return NVM_EMPTY;
    }
    if (slot->magic == MAGIC && (slot->layout == 1U || slot->layout == 2U)) {
        status = NVM_OLD;
    } else if (slot->magic != MAGIC || slot->layout != LAYOUT ||
               !secmem_equal(slot->mark, VALID, sizeof VALID)) {
        status = NVM_CORRUPT;
    } else if (!hash(slot, offsetof(nvm_record_t, checksum), checksum)) {
        status = NVM_FAILED;
    } else if (!secmem_equal(checksum, slot->checksum, sizeof checksum)) {
        status = NVM_CORRUPT;
    } else if (slot->node != node) {
        status = NVM_WRONG_NODE;
    }
    return status;
}

uint64_t nvm_age(const nvm_record_t *record)
{
    return (uint64_t)record->versions[0] + record->versions[1];
}

nvm_status_t nvm_load(char node, nvm_sets_t *sets)
{
    /* The reason to report if no slot is valid: the most telling one. */
    static const uint8_t WEIGHT[] = {[NVM_OK] = 0U,         [NVM_EMPTY] = 1U,  [NVM_CORRUPT] = 2U,
                                     [NVM_WRONG_NODE] = 4U, [NVM_FAILED] = 5U, [NVM_OLD] = 3U};
    nvm_status_t why = NVM_EMPTY;

    sets->best = NULL;
    sets->other = NULL;
    for (uint32_t i = 0; i < NVM_PORT_SLOTS; i++) {
        const nvm_record_t *slot = slot_at(i);
        nvm_status_t status = nvm_check(node, slot);

        if (status != NVM_OK) {
            why = WEIGHT[status] > WEIGHT[why] ? status : why;
        } else if (sets->best == NULL) {
            sets->best = slot;
        } else if (nvm_age(slot) > nvm_age(sets->best)) {
            sets->other = sets->best;
            sets->best = slot;
        } else if (sets->other == NULL || nvm_age(slot) > nvm_age(sets->other)) {
            sets->other = slot;
        }
    }
    return sets->best != NULL ? NVM_OK : why;
}

bool nvm_erase(const nvm_record_t *slot)
{
    return nvm_port_erase(slot_of(slot)) && blank(slot);
}

void nvm_tidy(char node)
{
    nvm_sets_t sets;

    if (nvm_load(node, &sets) != NVM_OK) {
        return;
    }
    for (uint32_t i = 0; i < NVM_PORT_SLOTS; i++) {
        const nvm_record_t *slot = slot_at(i);
        nvm_status_t status = nvm_check(node, slot);
        bool spare = status == NVM_OK && slot != sets.best && slot != sets.other;

        if (status == NVM_CORRUPT || status == NVM_OLD || spare) {
            (void)nvm_erase(slot);
        }
    }
}

void nvm_write_begin(nvm_writer_t *writer, char node, nvm_record_t *record, const nvm_record_t *keep)
{
    record->magic = MAGIC;
    record->layout = LAYOUT;
    record->node = node;
    memset(record->reserved, 0, sizeof record->reserved);
    writer->record = record;
    writer->slot = keep != NULL && slot_of(keep) == 0U ? 1U : 0U;
    writer->written = 0;
    writer->next = NVM_ERASE;
}

nvm_status_t nvm_write_step(nvm_writer_t *writer, const nvm_record_t **stored)
{
    nvm_record_t *record = writer->record;
    const nvm_record_t *slot = slot_at(writer->slot);
    const uint32_t end = offsetof(nvm_record_t, mark);
    uint8_t checksum[KDF_HASH_BYTES];
    bool ok;

    *stored = NULL;
    if (writer->next == NVM_ERASE) {
        ok = hash(record, offsetof(nvm_record_t, checksum), record->checksum) && nvm_erase(slot);
        writer->next = NVM_WRITE;
    } else if (writer->next == NVM_WRITE) {
        uint32_t left = end - writer->written;
        uint32_t len = left < WRITE_BYTES ? left : WRITE_BYTES;

        ok = nvm_port_write(writer->slot, writer->written, (const uint8_t *)record + writer->written, len);
        writer->written += len;
        if (writer->written == end) {
            writer->next = NVM_MARK;
        }
    } else {
        /* The set counts from the moment the mark is there: check what the flash holds first. */
        ok = !nvm_port_damaged(slot, end) && secmem_equal(slot, record, end) &&
             hash(slot, offsetof(nvm_record_t, checksum), checksum) &&
             secmem_equal(checksum, slot->checksum, sizeof checksum) &&
             nvm_port_write(writer->slot, end, VALID, sizeof VALID) &&
             nvm_check(record->node, slot) == NVM_OK;
        if (ok) {
            *stored = slot;
            return NVM_OK;
        }
    }
    return ok ? NVM_BUSY : NVM_FAILED;
}

const char *nvm_status_name(nvm_status_t status)
{
    static const char *const NAMES[] = {"OK",     "EMPTY",        "CORRUPT", "WRONG_NODE",
                                        "FAILED", "OLD_KEY_PAGE", "BUSY"};

    return NAMES[status];
}

const uint8_t *nvm_load_anchor(void)
{
    const anchor_t *anchor = nvm_port_anchor();

    return nvm_port_damaged(anchor, sizeof *anchor) ? NULL : anchor_key(anchor, ANCHOR_CERT);
}
