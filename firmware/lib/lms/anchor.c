#include "anchor.h"

#include <string.h>

_Static_assert(sizeof(anchor_t) == 4U + LMS_HSS_KEY_BYTES + KDF_HASH_BYTES, "no padding");

const uint8_t *anchor_key(const anchor_t *anchor, uint32_t magic)
{
    static const uint8_t TYPES[12] = {0, 0, 0, 1, 0, 0, 0, LMS_SHA256_M32_H15, 0, 0, 0, LMOTS_SHA256_N32_W8};
    const kdf_part_t part = {anchor, offsetof(anchor_t, checksum)};
    uint8_t checksum[KDF_HASH_BYTES];
    bool ok;

    ok = anchor->magic == magic && memcmp(anchor->key, TYPES, sizeof TYPES) == 0 &&
         kdf_sha256(&part, 1U, checksum) && memcmp(checksum, anchor->checksum, sizeof checksum) == 0;
    return ok ? anchor->key : NULL;
}
