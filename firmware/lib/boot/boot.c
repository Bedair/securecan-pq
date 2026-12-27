#include "boot.h"

#include <string.h>

static bool may_start(char node, image_bank_t bank, uint32_t least_security, bool *trial)
{
    const image_header_t *header = image_header(bank);

    if (image_mark(bank, IMAGE_COMPLETE) != IMAGE_SET || image_port_damaged(header, sizeof *header) ||
        image_judge(&header->manifest, node, least_security, 0U) != IMAGE_OK) {
        return false;
    }
    *trial = image_mark(bank, IMAGE_CONFIRMED) != IMAGE_SET;
    /* If the CONFIRMED mark was cut off while it was written, STARTED is there: the image is not started again. */
    return !*trial || (image_mark(bank, IMAGE_ACTIVATED) == IMAGE_SET &&
                       image_mark(bank, IMAGE_STARTED) == IMAGE_BLANK);
}

static bool intact(image_bank_t bank, lms_hash_t hash, void (*idle)(void))
{
    static uint8_t signature[LMS_HSS_H15_W8_BYTES];
    static lms_verify_t check;
    const image_header_t *header = image_header(bank);
    const uint8_t *anchor = image_anchor();
    lms_result_t result;

    if (anchor == NULL) {
        return false;
    }
    memcpy(signature, header->signature, sizeof signature);
    image_begin_check(&check, hash, anchor, &header->manifest, signature);
    do {
        idle();
        result = lms_step(&check, BOOT_HASHES_PER_STEP);
    } while (result == LMS_BUSY);
    return result == LMS_GOOD && image_check_content(bank, &header->manifest) == IMAGE_OK;
}

boot_choice_t boot_choose(char node, bool can_swap, lms_hash_t hash, void (*idle)(void))
{
    uint32_t least_security = image_least_security();
    bool possible[IMAGE_BANKS];
    bool trial[IMAGE_BANKS] = {false, false};
    image_bank_t first;

    possible[IMAGE_RUNNING] = may_start(node, IMAGE_RUNNING, least_security, &trial[IMAGE_RUNNING]);
    possible[IMAGE_OTHER] = can_swap && may_start(node, IMAGE_OTHER, least_security, &trial[IMAGE_OTHER]);
    first = possible[IMAGE_OTHER] && (!possible[IMAGE_RUNNING] ||
                                      image_header(IMAGE_OTHER)->manifest.version >
                                          image_header(IMAGE_RUNNING)->manifest.version)
                ? IMAGE_OTHER
                : IMAGE_RUNNING;
    for (uint32_t i = 0; i < IMAGE_BANKS; i++) {
        image_bank_t bank = i == 0U ? first : first == IMAGE_OTHER ? IMAGE_RUNNING : IMAGE_OTHER;

        if (!possible[bank] || !intact(bank, hash, idle)) {
            continue;
        }
        if (bank == IMAGE_OTHER) {
            return (boot_choice_t){.action = BOOT_SWAP, .trial = trial[bank]};
        }
        if (!trial[bank] || image_set_mark(bank, IMAGE_STARTED)) {
            return (boot_choice_t){.action = BOOT_START, .trial = trial[bank]};
        }
    }
    return (boot_choice_t){.action = BOOT_NOTHING, .trial = false};
}
