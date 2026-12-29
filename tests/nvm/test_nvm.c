/* nvm and the PROV command against a fake flash page. */
#include <stdio.h>
#include <string.h>

#include "anchor.h"
#include "check.h"
#include "nvm.h"
#include "nvm_port.h"
#include "prov.h"
#include "test_only_sha256.h"

static _Alignas(16) uint8_t slots[4][8192];
static _Alignas(16) uint8_t anchor_page[8192];
static bool erase_fails;
static uint32_t writes_left = UINT32_MAX; /* Then a write stops half-way */
static bool bit_stuck;
static const void *bad_slot;

const void *nvm_port_slot(uint32_t slot)
{ return slots[slot]; }
const void *nvm_port_anchor(void) { return anchor_page; }
bool nvm_port_damaged(const void *area, size_t len)
{
    CHECK(len > 0U);
    return area == bad_slot;
}

bool nvm_port_erase(uint32_t slot)
{
    if (!erase_fails) {
        memset(slots[slot], 0xFF, sizeof slots[slot]);
    }
    return !erase_fails;
}

bool nvm_port_write(uint32_t slot, uint32_t offset, const void *data, size_t len)
{
    CHECK(len > 0U && (len | offset) % 16U == 0U && offset + len <= sizeof slots[slot]);
    for (size_t i = 0; i < len; i++) {
        CHECK(slots[slot][offset + i] == 0xFFU); /* Written once only */
    }
    if (writes_left == 0U) {
        memcpy(&slots[slot][offset], data, len / 2U);
        return false;
    }
    writes_left--;
    memcpy(&slots[slot][offset], data, len);
    if (bit_stuck && offset == 0U) {
        slots[slot][100] ^= 1U;
    }
    return true;
}

static nvm_keys_t keys;

static void make_keys(uint8_t seed)
{
    uint8_t *k = (uint8_t *)&keys;
    for (size_t i = 0; i < sizeof keys; i++) {
        k[i] = (uint8_t)(seed + i * 13U + (i >> 8));
    }
}

static bool holds_keys(const nvm_record_t *set)
{
    return set != NULL && memcmp(&set->keys, &keys, sizeof keys) == 0;
}

/* Exactly one set, with the current keys. */
static bool stored(void)
{
    nvm_sets_t sets;
    return nvm_load('B', &sets) == NVM_OK && holds_keys(sets.best) && sets.other == NULL;
}

static nvm_status_t load(void)
{
    nvm_sets_t sets;
    nvm_status_t status = nvm_load('B', &sets);
    CHECK((status == NVM_OK) == (sets.best != NULL));
    return status;
}

static nvm_status_t store(uint32_t va, uint32_t vb, const nvm_record_t *keep, const nvm_record_t **where)
{
    static nvm_record_t record;
    nvm_writer_t w;
    nvm_status_t status;

    record.keys = keys;
    record.versions[0] = va;
    record.versions[1] = vb;
    nvm_write_begin(&w, 'B', &record, keep);
    do {
        status = nvm_write_step(&w, where);
    } while (status == NVM_BUSY);
    return status;
}

static void erase_all(void)
{
    for (uint32_t i = 0; i < 4U; i++) {
        CHECK(nvm_port_erase(i));
    }
}

static void test_record(void)
{
    const nvm_record_t *first;
    const nvm_record_t *second;
    nvm_sets_t sets;
    uint8_t *page;

    CHECK(offsetof(nvm_record_t, keys) == 16U && sizeof(nvm_record_t) == 16U + 3648U + 32U + 16U);
    erase_all();
    CHECK(load() == NVM_EMPTY);
    make_keys(1);
    CHECK(store(1, 1, NULL, &first) == NVM_OK && stored());
    page = first == (const void *)slots[0] ? slots[0] : slots[1];
    CHECK(nvm_load('A', &sets) == NVM_WRONG_NODE && sets.best == NULL);

    /* Every byte is covered, the mark too. */
    for (size_t i = 0; i < sizeof(nvm_record_t); i++) {
        page[i] ^= 0x10U;
        CHECK(load() == NVM_CORRUPT);
        page[i] ^= 0x10U;
    }
    CHECK(stored());

    /* Older layouts are refused by name. */
    for (uint8_t layout = 1; layout <= 2U; layout++) {
        page[4] = layout;
        CHECK(load() == NVM_OLD && strcmp(nvm_status_name(NVM_OLD), "OLD_KEY_PAGE") == 0);
        prov_answer_t a = prov_command('B', "STATUS", 0);
        CHECK(!a.ok && strcmp(a.state, "OLD_KEY_PAGE") == 0 && a.versions[0] == 0U);
        nvm_tidy('B'); /* Without a valid set, nothing is erased */
        CHECK(load() == NVM_OLD);
    }
    page[4] = 3U;
    CHECK(stored());
    test_only_hash_fails = true;
    CHECK(load() == NVM_FAILED);
    test_only_hash_fails = false;
    bad_slot = page;
    CHECK(load() == NVM_CORRUPT && nvm_check('B', first) == NVM_CORRUPT);
    bad_slot = NULL;
    CHECK(stored());

    /* A second set goes to the other slot; the higher versions win. */
    make_keys(2);
    CHECK(store(1, 2, first, &second) == NVM_OK && second != first);
    CHECK(nvm_load('B', &sets) == NVM_OK && sets.best == second && sets.other == first);
    CHECK(holds_keys(sets.best) && nvm_age(sets.best) == 3U);
    nvm_tidy('B');
    CHECK(nvm_load('B', &sets) == NVM_OK && sets.other == first);
    CHECK(nvm_erase(first) && stored());

    /* Stopped at any write: the old set is still the only one, and the remains can be erased. */
    for (uint32_t n = 0; n < 5U; n++) {
        const nvm_record_t *none;
        const nvm_record_t *part = second == (const void *)slots[0] ? (void *)slots[1] : (void *)slots[0];

        make_keys(3);
        writes_left = n;
        CHECK(store(2, 2, second, &none) == NVM_FAILED && none == NULL);
        writes_left = UINT32_MAX;
        make_keys(2);
        CHECK(stored() && nvm_check('B', part) == NVM_CORRUPT);
        nvm_tidy('B');
        CHECK(stored() && nvm_check('B', part) == NVM_EMPTY);
    }

    erase_fails = true;
    CHECK(store(2, 2, second, &first) == NVM_FAILED && stored() && !nvm_erase(second));
    erase_fails = false;
    bit_stuck = true;
    CHECK(store(2, 2, second, &first) == NVM_FAILED && stored());
    bit_stuck = false;
}

static void test_anchor(void)
{
    static const uint8_t types[12] = {0, 0, 0, 1, 0, 0, 0, 7, 0, 0, 0, 4};
    anchor_t a = {.magic = 0x41514353U};

    memset(anchor_page, 0xFF, sizeof anchor_page);
    CHECK(nvm_load_anchor() == NULL);
    for (size_t i = 0; i < sizeof a.key; i++) {
        a.key[i] = i < 12U ? types[i] : (uint8_t)(i * 7U);
    }
    CHECK(kdf_sha256(&(kdf_part_t){&a, 64}, 1, a.checksum));
    memcpy(anchor_page, &a, sizeof a);
    CHECK(memcmp(anchor_page, "SCQA", 4) == 0);
    CHECK(nvm_load_anchor() == anchor_page + 4 && prov_command('B', "STATUS", 0).anchor);
    for (size_t i = 0; i < sizeof a; i++) {
        anchor_page[i] ^= 2U;
        CHECK(nvm_load_anchor() == NULL);
        anchor_page[i] ^= 2U;
    }
    bad_slot = anchor_page;
    CHECK(nvm_load_anchor() == NULL);
    bad_slot = NULL;
    /* Intact, but for other parameters. */
    a.key[7] = 5U;
    CHECK(kdf_sha256(&(kdf_part_t){&a, 64}, 1, a.checksum));
    memcpy(anchor_page, &a, sizeof a);
    CHECK(nvm_load_anchor() == NULL);
}

static prov_answer_t send_data(uint32_t offset, uint32_t len)
{
    char text[40 + 2U * PROV_MAX_CHUNK + 4U];
    int n = sprintf(text, "DATA %u ", offset);

    for (uint32_t i = 0; i < len; i++) {
        n += sprintf(text + n, "%02x", ((const uint8_t *)&keys)[(offset + i) % sizeof keys]);
    }
    return prov_command('B', text, 0);
}

static uint32_t next_version = 1;

static prov_answer_t begin(void)
{
    char text[40];
    sprintf(text, "BEGIN B %u 4294967295", next_version);
    return prov_command('B', text, 0);
}

static void send_keys(void)
{
    CHECK(begin().ok);
    for (uint32_t done = 0; done < sizeof keys; done += PROV_MAX_CHUNK) {
        prov_answer_t a = send_data(done, PROV_MAX_CHUNK);
        CHECK(a.ok && !a.stored && a.received == done + PROV_MAX_CHUNK);
    }
}

static prov_answer_t commit(uint8_t flip)
{
    const kdf_part_t part = {&keys, sizeof keys};
    uint8_t hash[KDF_HASH_BYTES];
    char text[80];
    int n = sprintf(text, "COMMIT ");

    CHECK(kdf_sha256(&part, 1, hash));
    hash[31] ^= flip;
    for (size_t i = 0; i < sizeof hash; i++) {
        n += sprintf(text + n, "%02x", hash[i]);
    }
    return prov_command('B', text, 0);
}

static void expect_refused(prov_answer_t a, const char *why)
{
    CHECK(!a.ok && !a.stored && strcmp(a.state, why) == 0);
    /* Any error ends the transfer. */
    CHECK(strcmp(send_data(0, 1).state, "NOT_STARTED") == 0);
}

static void test_command(void)
{
    erase_all();
    CHECK(strcmp(prov_command('B', "STATUS", 0).state, "EMPTY") == 0);
    make_keys(2);
    send_keys();
    prov_answer_t a = commit(0);
    CHECK(a.ok && a.stored && stored());
    a = prov_command('B', "STATUS", 0);
    CHECK(a.ok && strcmp(a.state, "OK") == 0 && a.versions[0] == 1U && a.versions[1] == UINT32_MAX);

    /* Only higher versions, or the old set would win. */
    expect_refused(begin(), "OLD_VERSION");
    next_version = 2;
    static const char *const bad_version[] = {"BEGIN B", "BEGIN B 3", "BEGIN B 3 x", "BEGIN B 3 4 5",
                                              "BEGIN B 4294967296 1"};
    for (size_t i = 0; i < 5U; i++) {
        expect_refused(prov_command('B', bad_version[i], 0), "BAD_VERSION");
    }

    /* Refused transfers leave the stored keys alone. */
    expect_refused(send_data(0, 1), "NOT_STARTED");
    expect_refused(prov_command('B', "BEGIN A", 0), "WRONG_NODE");
    expect_refused(prov_command('B', "BEGIN", 0), "WRONG_NODE");
    CHECK(begin().ok);
    expect_refused(send_data(64, 64), "BAD_OFFSET");
    CHECK(begin().ok);
    expect_refused(send_data(0, PROV_MAX_CHUNK + 1U), "BAD_DATA");
    static const char *const bad[] = {"DATA 0 ", "DATA 0 1", "DATA 0 123", "DATA 0 AB", "DATA 0 0g",
                                      "DATA 0"};
    for (size_t i = 0; i < 6U; i++) {
        CHECK(begin().ok);
        expect_refused(prov_command('B', bad[i], 0), "BAD_DATA");
    }
    static const char *const bad_offset[] = {"DATA", "DATA x 00", "DATA 100000 00"};
    for (size_t i = 0; i < 3U; i++) {
        CHECK(begin().ok);
        expect_refused(prov_command('B', bad_offset[i], 0), "BAD_OFFSET");
    }
    CHECK(begin().ok && send_data(0, 64).ok);
    expect_refused(commit(0), "INCOMPLETE");
    send_keys();
    expect_refused(send_data(sizeof keys, 1), "BAD_DATA"); /* One byte too many */
    send_keys();
    expect_refused(commit(1), "BAD_HASH");
    send_keys();
    expect_refused(prov_command('B', "COMMIT", 0), "BAD_HASH");
    CHECK(begin().ok);
    expect_refused(prov_command('B', "DATAX", 0), "UNKNOWN");
    CHECK(stored());

    /* Abandoned transfers are forgotten. */
    CHECK(prov_command('B', "BEGIN B 2 4294967295", 1000).ok);
    prov_poll(1000 + PROV_TIMEOUT_MS - 1U);
    CHECK(send_data(0, 64).ok);
    CHECK(prov_command('B', "BEGIN B 2 4294967295", 1000).ok);
    prov_poll(1000 + PROV_TIMEOUT_MS);
    CHECK(strcmp(send_data(0, 64).state, "NOT_STARTED") == 0);
    CHECK(begin().ok && prov_command('B', "ABORT", 0).ok);
    CHECK(strcmp(send_data(0, 64).state, "NOT_STARTED") == 0);

    /* Replaced by new keys; and a failed write is reported. */
    make_keys(3);
    send_keys();
    CHECK(commit(0).ok && stored());
    next_version = 3;
    make_keys(4);
    send_keys();
    writes_left = 2;
    a = commit(0);
    CHECK(!a.ok && a.stored && strcmp(a.state, "FAILED") == 0);
    make_keys(3);
    CHECK(stored()); /* The old keys are still there */
    writes_left = UINT32_MAX;
}

/* After a firmware update the current set is in slot 2 or 3. New sets go into slots 0 and 1 all the same. */
static void test_four_slots(void)
{
    const nvm_record_t *at[4];
    nvm_sets_t sets;

    for (uint32_t swapped = 0; swapped < 2U; swapped++) {
        erase_all();
        make_keys(1);
        CHECK(store(1, 1, NULL, &at[0]) == NVM_OK && at[0] == (void *)slots[0]);
        memcpy(slots[2U + swapped], slots[0], 8192);
        CHECK(nvm_port_erase(0) && nvm_load('B', &sets) == NVM_OK && sets.best == (void *)slots[2U + swapped]);
        make_keys(2);
        CHECK(store(1, 2, sets.best, &at[1]) == NVM_OK && at[1] == (void *)slots[0]);
        CHECK(nvm_load('B', &sets) == NVM_OK && sets.best == at[1] && sets.other == (void *)slots[2U + swapped]);
        CHECK(nvm_erase(sets.other) && stored());
    }
    /* Four sets: the best two are found wherever they are, and the others go. */
    for (uint32_t first = 0; first < 4U; first++) {
        erase_all();
        for (uint32_t i = 0; i < 4U; i++) {
            make_keys((uint8_t)i);
            CHECK(nvm_port_erase(0) && store(10, i + 1U, NULL, &at[0]) == NVM_OK);
            if ((first + i) % 4U != 0U) {
                memcpy(slots[(first + i) % 4U], slots[0], 8192);
            } else {
                memcpy(anchor_page, slots[0], 8192); /* Kept aside: slot 0 is needed to make the others */
            }
        }
        memcpy(slots[0], anchor_page, 8192);
        CHECK(nvm_load('B', &sets) == NVM_OK && sets.best == (void *)slots[(first + 3U) % 4U]);
        CHECK(sets.other == (void *)slots[(first + 2U) % 4U]);
        nvm_tidy('B');
        CHECK(nvm_check('B', (void *)slots[first]) == NVM_EMPTY);
        CHECK(nvm_check('B', (void *)slots[(first + 1U) % 4U]) == NVM_EMPTY);
        CHECK(nvm_load('B', &sets) == NVM_OK && sets.other != NULL);
        /* PROV leaves one. */
        next_version = 20;
        make_keys(9);
        send_keys();
        CHECK(commit(0).ok && stored());
    }
    next_version = 1;
}

int main(void)
{
    test_record();
    test_command();
    test_anchor();
    test_four_slots();
    return 0;
}
