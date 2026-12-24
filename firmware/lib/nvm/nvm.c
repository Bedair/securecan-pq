#include "nvm.h"

#include <stdbool.h>
#include <string.h>

#include "nvm_port.h"
#include "secmem.h"

#define MAGIC   0x4B514353U /* "SCQK" in memory */
#define ERASED  0xFFFFFFFFU
#define VERSION 1U

_Static_assert(sizeof(nvm_record_t) % 16U == 0U, "flash is written 16 bytes at a time");
_Static_assert(offsetof(nvm_record_t, checksum) == 16U + MLKEM_DK_BYTES + MLKEM_EK_BYTES,
               "no padding in the record");

static bool compute_checksum(const nvm_record_t *record, uint8_t checksum[KDF_HASH_BYTES])
{
    const kdf_part_t part = {record, offsetof(nvm_record_t, checksum)};

    return kdf_sha256(&part, 1U, checksum);
}

nvm_status_t nvm_load(char node, const nvm_keys_t **keys)
{
    const nvm_record_t *record = nvm_port_page();
    uint8_t checksum[KDF_HASH_BYTES];

    *keys = NULL;
    if (record->magic == ERASED) {
        return NVM_EMPTY;
    }
    if (record->magic != MAGIC || record->version != VERSION) {
        return NVM_CORRUPT;
    }
    if (!compute_checksum(record, checksum)) {
        return NVM_FAILED;
    }
    if (!secmem_equal(checksum, record->checksum, sizeof checksum)) {
        return NVM_CORRUPT;
    }
    if (record->node != node) {
        return NVM_WRONG_NODE;
    }
    *keys = &record->keys;
    return NVM_OK;
}

nvm_status_t nvm_store(char node, nvm_record_t *record)
{
    const nvm_keys_t *keys;

    record->magic = MAGIC;
    record->version = VERSION;
    record->node = node;
    memset(record->reserved, 0, sizeof record->reserved);
    if (!compute_checksum(record, record->checksum) || !nvm_port_erase() ||
        !nvm_port_write(record, sizeof *record) ||
        !secmem_equal(nvm_port_page(), record, sizeof *record)) {
        return NVM_FAILED;
    }
    return nvm_load(node, &keys);
}

const char *nvm_status_name(nvm_status_t status)
{
    static const char *const NAMES[] = {"OK", "EMPTY", "CORRUPT", "WRONG_NODE", "FAILED"};

    return NAMES[status];
}
