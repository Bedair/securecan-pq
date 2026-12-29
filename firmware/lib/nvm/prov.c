#include "prov.h"

#include <string.h>

#include "nvm.h"
#include "parse.h"
#include "secmem.h"

static nvm_record_t record; /* Being received; secret */
static bool active;
static uint32_t received;
static uint32_t last_ms;

static void stop(void)
{
    secmem_zero(&record, sizeof record);
    active = false;
    received = 0;
}

static prov_answer_t answer(bool ok, const char *state)
{
    prov_answer_t a = {.ok = ok, .state = state, .received = received};

    if (!ok) {
        stop();
    }
    return a;
}

static prov_answer_t begin(char node, const char *text)
{
    const char name[2] = {node, '\0'};
    nvm_sets_t sets;

    stop();
    if (!parse_word(&text, name)) {
        return answer(false, "WRONG_NODE");
    }
    if (!parse_uint(&text, UINT32_MAX, &record.versions[0]) ||
        !parse_uint(&text, UINT32_MAX, &record.versions[1]) || *text != '\0') {
        return answer(false, "BAD_VERSION");
    }
    /* Otherwise the old set would win at the next start. */
    if (nvm_load(node, &sets) == NVM_OK && nvm_age(&record) <= nvm_age(sets.best)) {
        return answer(false, "OLD_VERSION");
    }
    active = true;
    return answer(true, "OK");
}

static prov_answer_t data(const char *text)
{
    uint8_t *keys = (uint8_t *)&record.keys;
    uint32_t left = (uint32_t)sizeof record.keys - received;
    uint32_t offset = 0;
    size_t n;

    if (!parse_uint(&text, sizeof record.keys, &offset) || offset != received) {
        return answer(false, "BAD_OFFSET");
    }
    n = parse_hex(text, keys + received, left < PROV_MAX_CHUNK ? left : PROV_MAX_CHUNK);
    if (n == 0U) {
        return answer(false, "BAD_DATA");
    }
    received += (uint32_t)n;
    return answer(true, "OK");
}

static prov_answer_t commit(char node, const char *text)
{
    const kdf_part_t part = {&record.keys, sizeof record.keys};
    uint8_t expected[KDF_HASH_BYTES];
    uint8_t actual[KDF_HASH_BYTES];
    prov_answer_t a;
    nvm_status_t status;
    nvm_sets_t sets;
    nvm_writer_t writer;
    const nvm_record_t *stored;

    if (received != sizeof record.keys) {
        return answer(false, "INCOMPLETE");
    }
    if (parse_hex(text, expected, sizeof expected) != sizeof expected ||
        !kdf_sha256(&part, 1U, actual) || !secmem_equal(actual, expected, sizeof actual)) {
        return answer(false, "BAD_HASH");
    }
    /* PROV replaces everything: the new set stays alone. */
    (void)nvm_load(node, &sets);
    nvm_write_begin(&writer, node, &record, sets.best);
    do {
        status = nvm_write_step(&writer, &stored);
    } while (status == NVM_BUSY);
    while (status == NVM_OK && nvm_load(node, &sets) == NVM_OK && sets.other != NULL) {
        status = nvm_erase(sets.other) ? NVM_OK : NVM_FAILED;
    }
    a = answer(status == NVM_OK, nvm_status_name(status));
    a.stored = true; /* Even after a failure: something in the flash has changed */
    stop();
    return a;
}

prov_answer_t prov_command(char node, const char *args, uint32_t now_ms)
{
    last_ms = now_ms;
    if (parse_word(&args, "STATUS")) {
        nvm_sets_t sets;
        nvm_status_t status = nvm_load(node, &sets);
        prov_answer_t a = {.ok = status == NVM_OK, .state = nvm_status_name(status), .received = received};

        if (sets.best != NULL) {
            memcpy(a.versions, sets.best->versions, sizeof a.versions);
        }
        a.anchor = nvm_load_anchor() != NULL;
        return a;
    }
    if (parse_word(&args, "BEGIN")) {
        return begin(node, args);
    }
    if (parse_word(&args, "ABORT")) {
        stop();
        return answer(true, "OK");
    }
    if (!active) {
        return answer(false, "NOT_STARTED");
    }
    if (parse_word(&args, "DATA")) {
        return data(args);
    }
    if (parse_word(&args, "COMMIT")) {
        return commit(node, args);
    }
    return answer(false, "UNKNOWN");
}

void prov_poll(uint32_t now_ms)
{
    if (active && now_ms - last_ms >= PROV_TIMEOUT_MS) {
        stop();
    }
}
