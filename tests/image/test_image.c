/* Manifest, marks, security versions, and the bootloader's choice, with flash that can lose power at any write. */
#include <string.h>

#include "anchor.h"
#include "boot.h"
#include "check.h"
#include "fake_slots.h"
#include "sha256_sw.h"

static fake_image_t image, older;
static uint32_t idles;

static void idle(void) { idles++; }

static boot_choice_t choose(void) { return boot_choose('B', true, sha256_sw, idle); }

/* Start-up as boot_main.c does it: swaps at most twice. Returns the running version, 0 if none. */
static uint32_t start(bool *trial)
{
    fake_power_on(0);
    for (uint32_t swaps = 0; swaps <= 2U; swaps++) {
        boot_choice_t c = boot_choose('B', swaps < 2U, sha256_sw, idle);

        if (c.action == BOOT_SWAP) {
            fake[0].running = 1U - fake[0].running;
        } else {
            if (trial != NULL) {
                *trial = c.trial;
            }
            return c.action == BOOT_START ? image_header(IMAGE_RUNNING)->manifest.version : 0U;
        }
    }
    CHECK(false);
    return 0;
}

static void test_judge(void)
{
    image_manifest_t m;

    CHECK(sizeof(image_manifest_t) == 68U && IMAGE_SIGNED_BYTES == 68U + 1616U);
    fake_make(&image, 'B', 5, 3, 4000);
    m = image.header.manifest;
    CHECK(image_judge(&m, 'B', 3, 4) == IMAGE_OK && image_judge(&m, 'B', 0, 0) == IMAGE_OK);
    CHECK(image_judge(&m, 'A', 3, 4) == IMAGE_WRONG_NODE);
    CHECK(image_judge(&m, 'B', 4, 4) == IMAGE_ROLLBACK);
    CHECK(image_judge(&m, 'B', 3, 5) == IMAGE_OLD_VERSION && image_judge(&m, 'B', 3, 6) == IMAGE_OLD_VERSION);
    m.hardware ^= 0x10000U;
    CHECK(image_judge(&m, 'B', 3, 4) == IMAGE_WRONG_HARDWARE);
    m = image.header.manifest;
    m.format = 2;
    CHECK(image_judge(&m, 'B', 3, 4) == IMAGE_BAD_MANIFEST);
    static const uint32_t sizes[] = {0, 8, 4001, IMAGE_MAX_BYTES + 16U, UINT32_MAX, 0xFFFFFFF0U};
    for (size_t i = 0; i < sizeof sizes / sizeof sizes[0]; i++) {
        m = image.header.manifest;
        m.size = sizes[i];
        CHECK(image_judge(&m, 'B', 3, 4) == IMAGE_BAD_MANIFEST);
    }
    m.size = IMAGE_MAX_BYTES;
    CHECK(image_judge(&m, 'B', 3, 4) == IMAGE_OK && IMAGE_MAX_BYTES == 192U * 1024U);
    for (int i = 0; i < IMAGE_CODES; i++) {
        CHECK(image_code_name((image_code_t)i)[0] != '?');
    }
    CHECK(strcmp(image_code_name(IMAGE_TIMEOUT), "TIMEOUT") == 0 && strcmp(image_code_name(IMAGE_ROLLBACK), "ROLLBACK") == 0);
}

/* Every byte that the signature or the hash covers matters to the bootloader too. */
static void test_changes(void)
{
    uint8_t *slot = fake[0].slot[0];

    fake_reset(0, 'F');
    fake_make(&image, 'B', 5, 1, 4000);
    fake_install(0, IMAGE_RUNNING, &image, IMAGE_CONFIRMED);
    CHECK(start(NULL) == 5U && idles >= 8U);
    for (size_t i = 0; i < sizeof(image_manifest_t); i++) {
        for (uint32_t bit = 0; bit < 8U; bit += 7U) {
            slot[i] ^= (uint8_t)(1U << bit);
            CHECK(choose().action == BOOT_NOTHING);
            slot[i] ^= (uint8_t)(1U << bit);
        }
    }
    for (size_t i = 0; i < LMS_HSS_H15_W8_BYTES; i += 23U) {
        slot[sizeof(image_manifest_t) + i] ^= 0x04U;
        CHECK(choose().action == BOOT_NOTHING);
        slot[sizeof(image_manifest_t) + i] ^= 0x04U;
    }
    for (size_t i = 0; i < 4000U; i += 39U) { /* 0 and 3978 among them; the last byte below */
        slot[IMAGE_AT + i] ^= 0x80U;
        CHECK(choose().action == BOOT_NOTHING);
        slot[IMAGE_AT + i] ^= 0x80U;
    }
    slot[IMAGE_AT + 3999U] ^= 1U;
    CHECK(choose().action == BOOT_NOTHING);
    slot[IMAGE_AT + 3999U] ^= 1U;
    /* Places that cannot be read any more */
    static const size_t bad[] = {0, 1024, 0x700, 0x730, IMAGE_AT, IMAGE_AT + 3984U};
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        fake[0].damaged = &slot[bad[i]];
        CHECK(choose().action == BOOT_NOTHING);
    }
    fake[0].damaged = NULL;
    CHECK(start(NULL) == 5U);

    /* The trust anchor: every byte, and the other purpose's. */
    for (size_t i = 0; i < sizeof(anchor_t); i++) {
        fake[0].anchor[i] ^= 2U;
        CHECK(image_anchor() == NULL && choose().action == BOOT_NOTHING);
        fake[0].anchor[i] ^= 2U;
    }
    fake[0].damaged = fake[0].anchor;
    CHECK(image_anchor() == NULL);
    fake[0].damaged = NULL;
    CHECK(image_anchor() != NULL);
    fake_reset(0, 'C');
    fake_install(0, IMAGE_RUNNING, &image, IMAGE_CONFIRMED);
    CHECK(choose().action == BOOT_NOTHING);
}

static void test_choice(void)
{
    bool trial;

    fake_reset(0, 'F');
    CHECK(start(NULL) == 0U);
    fake_make(&image, 'B', 7, 2, 9008);
    fake_make(&older, 'B', 5, 2, 4000);

    /* Which marks let an image start, on its own and against an older confirmed one. */
    for (int last = -1; last < 4; last++) {
        bool may = last == IMAGE_ACTIVATED || last == IMAGE_CONFIRMED;

        fake_reset(0, 'F');
        fake_install(0, IMAGE_RUNNING, &older, IMAGE_CONFIRMED);
        fake_install(0, IMAGE_OTHER, &image, (image_mark_t)last);
        CHECK(start(&trial) == (may ? 7U : 5U) && trial == (last == IMAGE_ACTIVATED));
        CHECK(fake[0].running == (may ? 1U : 0U));
        if (last == IMAGE_ACTIVATED) {
            CHECK(image_mark(IMAGE_RUNNING, IMAGE_STARTED) == IMAGE_SET);
            CHECK(start(&trial) == 5U && !trial && fake[0].running == 0U); /* One try only */
            CHECK(start(&trial) == 5U);
        }
    }
    /* Confirmed during its try: it stays. */
    fake_reset(0, 'F');
    fake_install(0, IMAGE_RUNNING, &older, IMAGE_CONFIRMED);
    fake_install(0, IMAGE_OTHER, &image, IMAGE_ACTIVATED);
    CHECK(start(&trial) == 7U && trial && image_set_mark(IMAGE_RUNNING, IMAGE_CONFIRMED));
    CHECK(start(&trial) == 7U && !trial && fake[0].running == 1U);
    /* The newer one is damaged: back to the older one, unless its security version is too low by now. */
    fake[0].slot[1][IMAGE_AT + 77U] ^= 1U;
    CHECK(start(NULL) == 5U && fake[0].running == 0U);
    CHECK(image_raise_security(2) && start(NULL) == 5U);
    CHECK(image_raise_security(3) && start(NULL) == 0U);

    /* If swapping does not work, the image that is there runs. */
    fake_reset(0, 'F');
    fake_install(0, IMAGE_RUNNING, &older, IMAGE_CONFIRMED);
    fake_install(0, IMAGE_OTHER, &image, IMAGE_CONFIRMED);
    CHECK(choose().action == BOOT_SWAP);
    CHECK(boot_choose('B', false, sha256_sw, idle).action == BOOT_START);
    /* Another node's image */
    CHECK(boot_choose('A', true, sha256_sw, idle).action == BOOT_NOTHING);

    /* The STARTED mark cannot be written: no try without it. */
    fake_reset(0, 'F');
    fake_install(0, IMAGE_RUNNING, &older, IMAGE_CONFIRMED);
    fake_install(0, IMAGE_OTHER, &image, IMAGE_ACTIVATED);
    fake[0].running = 1U;
    fake[0].fail_at = 1;
    CHECK(choose().action == BOOT_SWAP);
}

static void test_marks(void)
{
    fake_reset(0, 'F');
    for (int m = 0; m < 4; m++) {
        uint8_t *place = &fake[0].slot[1][0x700 + 16 * m];

        CHECK(image_mark(IMAGE_OTHER, (image_mark_t)m) == IMAGE_BLANK);
        CHECK(image_set_mark(IMAGE_OTHER, (image_mark_t)m) && !image_set_mark(IMAGE_OTHER, (image_mark_t)m));
        for (int i = 0; i < 16; i++) {
            place[i] ^= 1U;
            CHECK(image_mark(IMAGE_OTHER, (image_mark_t)m) == IMAGE_SPOILT);
            place[i] ^= 1U;
        }
        CHECK(image_mark(IMAGE_OTHER, (image_mark_t)m) == IMAGE_SET);
    }
}

/* The power fails at each mark: always an image afterwards, and never a second try. */
static void test_power(void)
{
    static const image_mark_t steps[] = {IMAGE_ACTIVATED, IMAGE_STARTED, IMAGE_CONFIRMED};

    fake_make(&image, 'B', 7, 2, 9008);
    fake_make(&older, 'B', 5, 2, 4000);
    for (size_t i = 0; i < 3U; i++) {
        fake_reset(0, 'F');
        fake_install(0, IMAGE_RUNNING, &older, IMAGE_CONFIRMED);
        fake_install(0, IMAGE_OTHER, &image, (image_mark_t)(steps[i] - 1));
        if (steps[i] == IMAGE_ACTIVATED) {
            fake[0].cut_at = 1;
            CHECK(!image_set_mark(IMAGE_OTHER, IMAGE_ACTIVATED));
        } else {
            fake[0].running = 1U;
            fake[0].cut_at = 1;
            if (steps[i] == IMAGE_STARTED) {
                CHECK(choose().action != BOOT_START);
            } else {
                CHECK(!image_set_mark(IMAGE_RUNNING, IMAGE_CONFIRMED));
            }
        }
        CHECK(start(NULL) == 5U && start(NULL) == 5U);
    }
}

static bool level(uint32_t version)
{
    return image_logged_security(IMAGE_RUNNING) == version && image_logged_security(IMAGE_OTHER) == version;
}

static void test_security(void)
{
    fake_reset(0, 'F');
    CHECK(image_least_security() == 0U && image_raise_security(0));
    CHECK(fake[0].operations == 0U);
    /* Far more than both pages hold, with swaps, power failures and damaged entries in between. */
    uint32_t least = 0;
    for (uint32_t v = 1; v < 3000U; v++) {
        if (v % 5U == 0U) {
            fake[0].running = 1U - fake[0].running;
        }
        if (v % 7U == 0U) {
            fake[0].cut_at = fake[0].operations + 1U + v % 2U;
        }
        bool ok = image_raise_security(v);
        bool cut = fake[0].cut;
        fake_power_on(0);
        CHECK(ok || cut);
        CHECK(!ok || image_least_security() == v);
        CHECK(image_least_security() == v || image_least_security() == least);
        least = image_least_security();
        CHECK(image_level_security() && level(least)); /* As at the next start */
        CHECK(image_raise_security(v - 1U) && image_least_security() >= v - 1U);
        least = image_least_security();
        CHECK(level(least));
    }
    CHECK(least >= 2998U);
    /* The power fails at each step of a commit, with room in the pages and with both full (erase, write, erase,
     * write). The limit is always the old or the new version, and the next start makes the banks equal. */
    for (uint32_t full = 0; full < 2U; full++) {
        uint32_t before = full == 1U ? 512U : 3U;
        uint32_t steps = full == 1U ? 4U : 2U;

        for (uint32_t cut = 1; cut <= 2U * steps; cut++) {
            fake_reset(0, 'F');
            for (uint32_t v = 1; v <= before; v++) {
                CHECK(image_raise_security(v));
            }
            fake[0].running = cut > steps;
            fake[0].cut_at = fake[0].operations + (cut - 1U) % steps + 1U;
            CHECK(!image_raise_security(2000));
            fake_power_on(0);
            uint32_t now = image_least_security();
            CHECK(now == ((cut - 1U) % steps + 1U <= steps / 2U ? before : 2000U));
            CHECK(image_level_security() && level(now));
            CHECK(image_raise_security(2000) && level(2000));
        }
    }
    /* A full page with the higher versions is not erased while the other bank cannot take them. */
    fake_reset(0, 'F');
    for (uint32_t v = 1; v <= 512U; v++) {
        CHECK(image_raise_security(v));
    }
    memset(fake[0].log[1], 0, sizeof fake[0].log[1]); /* Full of nonsense */
    fake[0].fail_at = fake[0].operations + 1U;
    CHECK(!image_raise_security(513) && image_least_security() == 512U);
    CHECK(image_raise_security(513) && level(513));
    /* Both pages are full. One is erased, and then it cannot be written: the other one must stay. */
    fake_reset(0, 'F');
    for (uint32_t v = 1; v <= 512U; v++) {
        CHECK(image_raise_security(v));
    }
    fake[0].fail_at = fake[0].operations + 2U;
    CHECK(!image_raise_security(600) && image_least_security() == 512U);
    CHECK(image_raise_security(600) && level(600));
    /* Both are full and differ: the lower one is brought up first, so that the commit works at once. */
    fake_reset(0, 'F');
    for (uint32_t v = 1; v <= 511U; v++) {
        CHECK(image_raise_security(v));
    }
    fake[0].cut_at = fake[0].operations + 2U;
    CHECK(!image_raise_security(512));
    fake_power_on(0);
    CHECK(image_logged_security(IMAGE_OTHER) == 512U && image_logged_security(IMAGE_RUNNING) == 511U);
    CHECK(image_raise_security(600) && level(600));
    /* A write that went wrong without an error is noticed, in either bank. */
    for (uint32_t i = 1; i <= 2U; i++) {
        fake_reset(0, 'F');
        fake[0].spoil_at = i;
        CHECK(!image_raise_security(7) && image_raise_security(7) && level(7));
    }
    /* Entries that are damaged do not count, and no new one goes there. */
    fake_reset(0, 'F');
    CHECK(image_raise_security(5) && image_raise_security(9) && level(9));
    for (uint32_t i = 0; i < 12U; i++) {
        fake[0].log[1][16U + i] ^= 1U;
        CHECK(image_logged_security(IMAGE_OTHER) == 5U && image_least_security() == 9U);
        fake[0].log[1][16U + i] ^= 1U;
    }
    fake[0].damaged = &fake[0].log[1][16];
    CHECK(image_logged_security(IMAGE_OTHER) == 5U && image_least_security() == 9U);
    fake[0].damaged = &fake[0].log[1][32];
    CHECK(image_raise_security(10) && fake[0].log[1][48] == 'S' && fake[0].log[1][32] == 0xFFU);
    fake[0].damaged = NULL;
    CHECK(image_raise_security(UINT32_MAX) && image_least_security() == UINT32_MAX);
}

int main(void)
{
    test_judge();
    test_changes();
    test_choice();
    test_marks();
    test_power();
    test_security();
    return 0;
}
