#include "fake_slots.h"

#include <string.h>

#include "anchor.h"
#include "check.h"
#include "sha256_sw.h"
#include "test_only_lms_sign.h"

fake_flash_t fake[2];
int fake_node;

static uint32_t physical(image_bank_t bank)
{
    return bank == IMAGE_RUNNING ? fake[fake_node].running : 1U - fake[fake_node].running;
}

const uint8_t *image_port_slot(image_bank_t bank) { return fake[fake_node].slot[physical(bank)]; }
const uint8_t *image_port_log(image_bank_t bank) { return fake[fake_node].log[physical(bank)]; }
const void *image_port_anchor(void) { return fake[fake_node].anchor; }

bool image_port_damaged(const void *area, size_t len)
{
    const uint8_t *bad = fake[fake_node].damaged;
    const uint8_t *from = area;

    CHECK(len > 0U);
    return bad != NULL && from < bad + 16 && bad < from + len;
}

/* Counts the operation. False: it does not (fully) happen. */
static bool operate(fake_flash_t *f, bool *half)
{
    *half = false;
    if (f->cut) {
        return false;
    }
    f->operations++;
    if (f->operations == f->cut_at) {
        f->cut = true;
        *half = true;
        return false;
    }
    return f->operations != f->fail_at;
}

static bool erase(uint8_t *page)
{
    fake_flash_t *f = &fake[fake_node];
    bool half;
    bool ok = operate(f, &half);

    if (ok) {
        memset(page, 0xFF, IMAGE_PORT_PAGE);
        if (f->damaged != NULL && f->damaged >= page && f->damaged < page + IMAGE_PORT_PAGE) {
            f->damaged = NULL;
        }
    } else if (half) { /* Some bits are erased, others not yet */
        for (size_t i = 0; i < IMAGE_PORT_PAGE; i += 3U) {
            page[i] |= 0x5AU;
        }
    }
    return ok;
}

static bool write(uint8_t *to, const void *data, size_t len)
{
    fake_flash_t *f = &fake[fake_node];
    bool half;
    bool ok = operate(f, &half);

    CHECK(((uintptr_t)data & 3U) == 0U);
    if (ok || half) {
        for (size_t i = 0; i < len; i++) {
            CHECK(to[i] == 0xFFU); /* Written once only */
        }
        memcpy(to, data, half ? len / 2U : len);
        to[0] ^= f->operations == f->spoil_at ? 1U : 0U;
        if (half) { /* The 16 bytes being written cannot be read afterwards */
            f->damaged = to + len / 2U / 16U * 16U;
        }
    }
    return ok;
}

bool image_port_erase(uint32_t page)
{
    CHECK(page < IMAGE_PORT_SLOT_PAGES);
    return erase(&fake[fake_node].slot[physical(IMAGE_OTHER)][page * IMAGE_PORT_PAGE]);
}

bool image_port_write(image_bank_t bank, uint32_t offset, const void *data, size_t len)
{
    CHECK(len > 0U && (len | offset) % 16U == 0U);
    CHECK(offset + len <= (bank == IMAGE_OTHER ? FAKE_SLOT_BYTES : IMAGE_PORT_PAGE));
    return write(&fake[fake_node].slot[physical(bank)][offset], data, len);
}

bool image_port_erase_log(image_bank_t bank) { return erase(fake[fake_node].log[physical(bank)]); }

bool image_port_write_log(image_bank_t bank, uint32_t offset, const void *data, size_t len)
{
    CHECK(len > 0U && (len | offset) % 16U == 0U && offset + len <= IMAGE_PORT_PAGE);
    return write(&fake[fake_node].log[physical(bank)][offset], data, len);
}

void fake_reset(int node, char firmware_anchor)
{
    anchor_t anchor = {.magic = firmware_anchor == 'F' ? ANCHOR_FIRMWARE : ANCHOR_CERT};

    memset(&fake[node], 0, sizeof fake[node]);
    memset(fake[node].slot, 0xFF, sizeof fake[node].slot);
    memset(fake[node].log, 0xFF, sizeof fake[node].log);
    test_only_lms_key(anchor.key);
    CHECK(sha256_sw(&(kdf_part_t){&anchor, offsetof(anchor_t, checksum)}, 1, anchor.checksum));
    memcpy(fake[node].anchor, &anchor, sizeof anchor);
}

void fake_power_on(int node)
{
    fake[node].cut = false;
    fake[node].cut_at = 0;
    fake[node].fail_at = 0;
    fake[node].spoil_at = 0;
}

void fake_sign(fake_image_t *image)
{
    test_only_lms_sign(image->header.signature, (const uint8_t *)&image->header.manifest,
                       sizeof image->header.manifest);
}

void fake_make(fake_image_t *image, char node, uint32_t version, uint32_t security, uint32_t size)
{
    image_manifest_t *m = &image->header.manifest;

    CHECK(size <= sizeof image->content);
    memset(image, 0, sizeof *image);
    for (uint32_t i = 0; i < size; i++) {
        image->content[i] = (uint8_t)(version * 7U + i * 13U + (i >> 8));
    }
    memcpy(m->domain, "SecureCAN-PQ fw v1", 18);
    m->node = node;
    m->format = 1;
    m->hardware = 0x05620001U;
    m->version = version;
    m->security = security;
    m->size = size;
    CHECK(sha256_sw(&(kdf_part_t){image->content, size}, 1, m->sha256));
    fake_sign(image);
}

void fake_install(int node, image_bank_t bank, const fake_image_t *image, image_mark_t last)
{
    int before = fake_node;
    uint8_t *slot;

    fake_node = node;
    slot = fake[node].slot[physical(bank)];
    memset(slot, 0xFF, FAKE_SLOT_BYTES);
    memcpy(slot, &image->header, sizeof image->header);
    memcpy(slot + IMAGE_AT, image->content, image->header.manifest.size);
    for (int mark = 0; mark <= (int)last; mark++) {
        CHECK(image_set_mark(bank, (image_mark_t)mark));
    }
    fake[node].operations = 0;
    fake_node = before;
}
