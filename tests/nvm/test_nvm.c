/* nvm and the PROV command against a fake flash page. */
#include <stdio.h>
#include <string.h>

#include "check.h"
#include "nvm.h"
#include "nvm_port.h"
#include "prov.h"
#include "test_only_sha256.h"

static _Alignas(16) uint8_t page[8192];
static bool erase_fails;
static bool write_fails;
static bool bit_stuck;

const void *nvm_port_page(void) { return page; }

bool nvm_port_erase(void)
{
    if (!erase_fails) {
        memset(page, 0xFF, sizeof page);
    }
    return !erase_fails;
}

bool nvm_port_write(const void *data, size_t len)
{
    CHECK(len % 16U == 0U && len <= sizeof page && page[0] == 0xFFU);
    if (write_fails) {
        memcpy(page, data, len / 2U);
        return false;
    }
    memcpy(page, data, len);
    if (bit_stuck) {
        page[100] ^= 1U;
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

static bool stored(void)
{
    const nvm_keys_t *found;
    return nvm_load('B', &found) == NVM_OK && memcmp(found, &keys, sizeof keys) == 0;
}

static void test_record(void)
{
    static nvm_record_t record;
    const nvm_keys_t *found;

    CHECK(nvm_port_erase());
    CHECK(nvm_load('B', &found) == NVM_EMPTY && found == NULL);
    make_keys(1);
    record.keys = keys;
    CHECK(nvm_store('B', &record) == NVM_OK && stored());
    CHECK(nvm_load('A', &found) == NVM_WRONG_NODE && found == NULL);

    /* Every byte is covered. */
    for (size_t i = 0; i < sizeof record; i++) {
        page[i] ^= 0x10U;
        CHECK(nvm_load('B', &found) == NVM_CORRUPT && found == NULL);
        page[i] ^= 0x10U;
    }
    CHECK(stored());
    test_only_hash_fails = true;
    CHECK(nvm_load('B', &found) == NVM_FAILED && found == NULL);
    test_only_hash_fails = false;

    erase_fails = true;
    CHECK(nvm_store('B', &record) == NVM_FAILED);
    erase_fails = false;
    write_fails = true;
    CHECK(nvm_store('B', &record) == NVM_FAILED && nvm_load('B', &found) == NVM_CORRUPT);
    write_fails = false;
    bit_stuck = true;
    CHECK(nvm_store('B', &record) == NVM_FAILED);
    bit_stuck = false;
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

static void send_keys(void)
{
    CHECK(prov_command('B', "BEGIN B", 0).ok);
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
    CHECK(nvm_port_erase());
    CHECK(strcmp(prov_command('B', "STATUS", 0).state, "EMPTY") == 0);
    make_keys(2);
    send_keys();
    prov_answer_t a = commit(0);
    CHECK(a.ok && a.stored && stored());
    a = prov_command('B', "STATUS", 0);
    CHECK(a.ok && strcmp(a.state, "OK") == 0);

    /* Refused transfers leave the stored keys alone. */
    expect_refused(send_data(0, 1), "NOT_STARTED");
    expect_refused(prov_command('B', "BEGIN A", 0), "WRONG_NODE");
    expect_refused(prov_command('B', "BEGIN", 0), "WRONG_NODE");
    CHECK(prov_command('B', "BEGIN B", 0).ok);
    expect_refused(send_data(64, 64), "BAD_OFFSET");
    CHECK(prov_command('B', "BEGIN B", 0).ok);
    expect_refused(send_data(0, PROV_MAX_CHUNK + 1U), "BAD_DATA");
    static const char *const bad[] = {"DATA 0 ", "DATA 0 1", "DATA 0 123", "DATA 0 AB", "DATA 0 0g"};
    for (size_t i = 0; i < 5U; i++) {
        CHECK(prov_command('B', "BEGIN B", 0).ok);
        expect_refused(prov_command('B', bad[i], 0), "BAD_DATA");
    }
    static const char *const bad_offset[] = {"DATA", "DATA x 00", "DATA 100000 00", "DATA 0"};
    for (size_t i = 0; i < 4U; i++) {
        CHECK(prov_command('B', "BEGIN B", 0).ok);
        expect_refused(prov_command('B', bad_offset[i], 0), "BAD_OFFSET");
    }
    CHECK(prov_command('B', "BEGIN B", 0).ok && send_data(0, 64).ok);
    expect_refused(commit(0), "INCOMPLETE");
    send_keys();
    expect_refused(send_data(sizeof keys, 1), "BAD_DATA"); /* One byte too many */
    send_keys();
    expect_refused(commit(1), "BAD_HASH");
    send_keys();
    expect_refused(prov_command('B', "COMMIT", 0), "BAD_HASH");
    CHECK(prov_command('B', "BEGIN B", 0).ok);
    expect_refused(prov_command('B', "DATAX", 0), "UNKNOWN");
    CHECK(stored());

    /* Abandoned transfers are forgotten. */
    CHECK(prov_command('B', "BEGIN B", 1000).ok);
    prov_poll(1000 + PROV_TIMEOUT_MS - 1U);
    CHECK(send_data(0, 64).ok);
    CHECK(prov_command('B', "BEGIN B", 1000).ok);
    prov_poll(1000 + PROV_TIMEOUT_MS);
    CHECK(strcmp(send_data(0, 64).state, "NOT_STARTED") == 0);
    CHECK(prov_command('B', "BEGIN B", 0).ok && prov_command('B', "ABORT", 0).ok);
    CHECK(strcmp(send_data(0, 64).state, "NOT_STARTED") == 0);

    /* Replaced by new keys; and a failed write is reported. */
    make_keys(3);
    send_keys();
    CHECK(commit(0).ok && stored());
    write_fails = true;
    send_keys();
    a = commit(0);
    CHECK(!a.ok && a.stored && strcmp(a.state, "FAILED") == 0 && !stored());
    write_fails = false;
}

int main(void)
{
    test_record();
    test_command();
    return 0;
}
