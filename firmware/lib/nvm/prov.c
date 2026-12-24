#include "prov.h"

#include <string.h>

#include "nvm.h"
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

/* If *text starts with word followed by a space or the end, moves behind both. */
static bool take_word(const char **text, const char *word)
{
    size_t len = strlen(word);

    if (strncmp(*text, word, len) != 0 || ((*text)[len] != ' ' && (*text)[len] != '\0')) {
        return false;
    }
    *text += len;
    if (**text == ' ') {
        (*text)++;
    }
    return true;
}

static int hex_digit(char c)
{
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    }
    return -1;
}

/* Decodes text up to its end. Returns the number of bytes; 0 if malformed or more than max. */
static size_t decode_hex(const char *text, uint8_t *out, size_t max)
{
    size_t n = 0;

    while (*text != '\0') {
        int high = hex_digit(text[0]);
        int low = high < 0 ? -1 : hex_digit(text[1]);

        if (low < 0 || n == max) {
            return 0;
        }
        out[n++] = (uint8_t)((high << 4) | low);
        text += 2;
    }
    return n;
}

static prov_answer_t data(const char *text)
{
    uint8_t *keys = (uint8_t *)&record.keys;
    uint32_t left = (uint32_t)sizeof record.keys - received;
    uint32_t offset = 0;
    size_t digits = 0;
    size_t n;

    for (; *text >= '0' && *text <= '9' && digits < 5U; text++, digits++) {
        offset = offset * 10U + (uint32_t)(*text - '0');
    }
    if (digits == 0U || *text != ' ' || offset != received) {
        return answer(false, "BAD_OFFSET");
    }
    n = decode_hex(text + 1, keys + received, left < PROV_MAX_CHUNK ? left : PROV_MAX_CHUNK);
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

    if (received != sizeof record.keys) {
        return answer(false, "INCOMPLETE");
    }
    if (decode_hex(text, expected, sizeof expected) != sizeof expected ||
        !kdf_sha256(&part, 1U, actual) || !secmem_equal(actual, expected, sizeof actual)) {
        return answer(false, "BAD_HASH");
    }
    status = nvm_store(node, &record);
    a = answer(status == NVM_OK, nvm_status_name(status));
    a.stored = true; /* Even after a failure: the old keys are gone */
    stop();
    return a;
}

prov_answer_t prov_command(char node, const char *args, uint32_t now_ms)
{
    last_ms = now_ms;
    if (take_word(&args, "STATUS")) {
        const nvm_keys_t *keys;
        prov_answer_t a = {.state = nvm_status_name(nvm_load(node, &keys)), .received = received};

        a.ok = keys != NULL;
        return a;
    }
    if (take_word(&args, "BEGIN")) {
        stop();
        if (args[0] != node || args[1] != '\0') {
            return answer(false, "WRONG_NODE");
        }
        active = true;
        return answer(true, "OK");
    }
    if (take_word(&args, "ABORT")) {
        stop();
        return answer(true, "OK");
    }
    if (!active) {
        return answer(false, "NOT_STARTED");
    }
    if (take_word(&args, "DATA")) {
        return data(args);
    }
    if (take_word(&args, "COMMIT")) {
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
