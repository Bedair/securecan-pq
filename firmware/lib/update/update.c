#include "update.h"

#include <string.h>

#include "parse.h"
#include "secmem.h"

#define DOMAIN_BYTES 16U
#define MSG_AT       (1U + DOMAIN_BYTES + 1U) /* In the work buffer, which starts with one unused byte */
#define DATA_AT      (MSG_AT + 2U)            /* Of a block */
#define CLI_CHUNK    64U

_Static_assert(DATA_AT % 4U == 0U, "the flash is written from aligned words");
_Static_assert(UPD_BLOCK_BYTES % UPD_WRITE_BYTES == 0U && UPD_WRITE_BYTES % 16U == 0U, "written 16 bytes at a time");
_Static_assert(UPD_MAX_REQUEST + UPD_SEAL_BYTES <= ISOTP_MAX_MESSAGE, "a block must fit ISO-TP's buffers");
_Static_assert(1U + IMAGE_SIGNED_BYTES <= UPD_MAX_REQUEST, "a manifest must fit the work buffer");

static const uint8_t MAC_DOMAIN[DOMAIN_BYTES] = {'S', 'e', 'c', 'u', 'r', 'e', 'C', 'A',
                                                 'N', '-', 'P', 'Q', ' ', 'u', 'p', 'd'};
static const uint8_t ACTIVATE[4] = {UPD_ACTIVATE, 0x01, 0xF0, 0x01};

static bool is_a(const upd_t *upd)
{
    return upd->config.node == 'A';
}

static uint8_t *message(upd_t *upd)
{
    return upd->work + MSG_AT;
}

static void put_u32(uint8_t *p, uint32_t value)
{
    for (uint32_t i = 0; i < 4U; i++) {
        p[i] = (uint8_t)(value >> (8U * i));
    }
}

static uint32_t get_u32(const uint8_t *p)
{
    return p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void report(const upd_t *upd, const char *state, image_code_t code, uint32_t now_us)
{
    const upd_event_t event = {.state = state,
                               .code = code,
                               .version = upd->header.manifest.version,
                               .security = upd->header.manifest.security,
                               .cycles = upd->cycles,
                               .total_us = now_us - upd->started};

    upd->config.event(&event);
}

/* --- Seal --- */

/* CMAC over domain, sender, message and counter; the last two are in place behind each other at msg. */
static bool tag_of(upd_t *upd, char sender, const uint8_t *msg, size_t len, uint8_t tag[HS_TAG_BYTES],
                   const uint8_t *expected)
{
    /* Answers have a small buffer of their own: a request may wait in the big one. */
    uint8_t small[DOMAIN_BYTES + 1U + UPD_MAX_ANSWER + 4U];
    uint8_t *start = msg == message(upd) ? upd->work + 1U : small;
    size_t total = DOMAIN_BYTES + 1U + len;

    if (start == small) {
        if (len > UPD_MAX_ANSWER + 4U) {
            return false;
        }
        memcpy(small + DOMAIN_BYTES + 1U, msg, len);
    }
    memcpy(start, MAC_DOMAIN, DOMAIN_BYTES);
    start[DOMAIN_BYTES] = (uint8_t)sender;
    return expected == NULL ? cmac_hw_sign(hs_session(upd->config.hs), start, total, tag, HS_TAG_BYTES)
                            : cmac_hw_verify(hs_session(upd->config.hs), start, total, expected, HS_TAG_BYTES);
}

/* msg has room for the seal behind its len bytes. */
static bool send_sealed(upd_t *upd, uint8_t *msg, size_t len, uint32_t now_us)
{
    put_u32(msg + len, upd->sent_counter + 1U);
    if (!tag_of(upd, upd->config.node, msg, len + 4U, msg + len + 4U, NULL) ||
        !isotp_send(upd->config.tp, msg, len + UPD_SEAL_BYTES, now_us)) {
        return false;
    }
    upd->sent_counter++;
    return true;
}

/* The length without the seal, or 0 if it is wrong or has been seen before. */
static size_t open_sealed(upd_t *upd, const uint8_t *msg, size_t len)
{
    size_t body = len - UPD_SEAL_BYTES;
    uint32_t counter;

    if (hs_session(upd->config.hs) == NULL || len <= UPD_SEAL_BYTES ||
        !tag_of(upd, is_a(upd) ? 'B' : 'A', msg, body + 4U, NULL, msg + body + 4U)) {
        return 0;
    }
    counter = get_u32(msg + body);
    if (counter <= upd->seen_counter) {
        return 0;
    }
    upd->seen_counter = counter;
    return body;
}

/* --- Server --- */

static void respond(upd_t *upd, const uint8_t *answer, uint32_t len)
{
    memcpy(upd->answer, answer, len);
    upd->answer_len = len;
}

static void refuse(upd_t *upd, uint8_t service, image_code_t code)
{
    uint8_t uds = code == IMAGE_BAD_LENGTH ? 0x13U
                  : code == IMAGE_SEQUENCE || code == IMAGE_BUSY ? 0x24U
                  : code == IMAGE_BAD_BLOCK ? 0x73U
                  : code == IMAGE_FAILED ? 0x72U
                  : code == IMAGE_NOT_STANDSTILL || code == IMAGE_TRIAL ? 0x22U
                                                                        : 0x70U;
    const uint8_t answer[4] = {UPD_NEGATIVE, service, uds, (uint8_t)code};

    respond(upd, answer, sizeof answer);
}

/* A verdict on an image, not on a request. */
static void reject(upd_t *upd, uint8_t service, image_code_t code, uint32_t now_us)
{
    upd->rejected[code]++;
    upd->phase = UPD_IDLE;
    report(upd, "REJECTED", code, now_us);
    refuse(upd, service, code);
}

static void start_download(upd_t *upd, const uint8_t *msg, size_t len, uint32_t now_us)
{
    const uint8_t *anchor;
    upd_running_t running = upd_running();
    image_code_t code;
    uint32_t start;

    if (!running.confirmed) {
        refuse(upd, UPD_DOWNLOAD, IMAGE_TRIAL); /* The other slot is still needed */
        return;
    }
    memset(&upd->header, 0, sizeof upd->header);
    upd->started = now_us;
    upd->cycles = 0;
    if (len != 1U + IMAGE_SIGNED_BYTES) {
        reject(upd, UPD_DOWNLOAD, IMAGE_BAD_LENGTH, now_us);
        return;
    }
    memcpy(&upd->header, msg + 1U, IMAGE_SIGNED_BYTES);
    code = image_judge(&upd->header.manifest, upd->config.node, running.least_security, running.version);
    anchor = image_anchor();
    if (code != IMAGE_OK || anchor == NULL) {
        reject(upd, UPD_DOWNLOAD, code != IMAGE_OK ? code : IMAGE_NO_ANCHOR, now_us);
        return;
    }
    memcpy(upd->signature, upd->header.signature, sizeof upd->signature);
    start = upd->config.cycles();
    image_begin_check(&upd->check, upd->config.hash, anchor, &upd->header.manifest, upd->signature);
    upd->cycles = upd->config.cycles() - start;
    upd->phase = UPD_CHECKING;
}

static void poll_check(upd_t *upd, uint32_t now_us)
{
    uint32_t start = upd->config.cycles();
    lms_result_t result = lms_step(&upd->check, UPD_HASHES_PER_POLL);

    upd->cycles += upd->config.cycles() - start;
    if (result == LMS_GOOD) {
        report(upd, "CHECKED", IMAGE_OK, now_us);
        upd->page = 0; /* The marks go first: from now on the slot holds no image */
        upd->phase = UPD_ERASING;
    } else if (result != LMS_BUSY) {
        reject(upd, UPD_DOWNLOAD, result == LMS_BAD ? IMAGE_BAD_SIGNATURE : IMAGE_FAILED, now_us);
    }
}

static void poll_erase(upd_t *upd, uint32_t now_us)
{
    static const uint8_t ANSWER[4] = {UPD_DOWNLOAD + 0x40U, 0x20, UPD_BLOCK_BYTES >> 8, UPD_BLOCK_BYTES & 0xFFU};
    uint32_t pages = 1U + (upd->header.manifest.size + IMAGE_PORT_PAGE - 1U) / IMAGE_PORT_PAGE;

    if (!image_port_erase(upd->page)) {
        reject(upd, UPD_DOWNLOAD, IMAGE_FAILED, now_us);
    } else if (++upd->page == pages) {
        upd->received = 0;
        upd->block = 0;
        upd->phase = UPD_RECEIVING;
        report(upd, "ERASED", IMAGE_OK, now_us);
        respond(upd, ANSWER, sizeof ANSWER);
    }
}

static void answer_block(upd_t *upd, uint8_t block)
{
    const uint8_t answer[2] = {UPD_DATA + 0x40U, block};

    respond(upd, answer, sizeof answer);
}

static void take_block(upd_t *upd, const uint8_t *msg, size_t len)
{
    uint32_t left = upd->header.manifest.size - upd->received;
    uint32_t expected = left < UPD_BLOCK_BYTES ? left : UPD_BLOCK_BYTES;

    if (upd->phase != UPD_RECEIVING || len < 2U) {
        refuse(upd, UPD_DATA, IMAGE_SEQUENCE);
    } else if (upd->received > 0U && msg[1] == upd->block) {
        answer_block(upd, upd->block); /* Our answer was lost */
    } else if (msg[1] != (uint8_t)(upd->block + 1U) || expected == 0U) {
        refuse(upd, UPD_DATA, IMAGE_BAD_BLOCK);
    } else if (len != 2U + expected) {
        refuse(upd, UPD_DATA, IMAGE_BAD_LENGTH);
    } else {
        upd->block_len = expected;
        upd->written = 0;
        upd->phase = UPD_WRITING;
    }
}

static void poll_write(upd_t *upd, uint32_t now_us)
{
    uint32_t left = upd->block_len - upd->written;
    uint32_t len = left < UPD_WRITE_BYTES ? left : UPD_WRITE_BYTES;

    if (!image_port_write(IMAGE_OTHER, IMAGE_AT + upd->received + upd->written,
                          upd->work + DATA_AT + upd->written, len)) {
        reject(upd, UPD_DATA, IMAGE_FAILED, now_us);
        return;
    }
    upd->written += len;
    if (upd->written == upd->block_len) {
        upd->received += upd->block_len;
        upd->block++;
        upd->phase = UPD_RECEIVING;
        answer_block(upd, upd->block);
    }
}

static void finish_download(upd_t *upd, size_t len)
{
    static const uint8_t ANSWER[1] = {UPD_EXIT + 0x40U};

    if (len != 1U) {
        refuse(upd, UPD_EXIT, IMAGE_BAD_LENGTH);
    } else if (upd->phase == UPD_READY) {
        respond(upd, ANSWER, sizeof ANSWER); /* Asked twice */
    } else if (upd->phase != UPD_RECEIVING || upd->received != upd->header.manifest.size) {
        refuse(upd, UPD_EXIT, IMAGE_SEQUENCE);
    } else {
        upd->phase = UPD_VERIFYING;
    }
}

/* What the flash really holds decides. The manifest goes in last, and then the mark that makes the slot count. */
static void poll_verify(upd_t *upd, uint32_t now_us)
{
    static const uint8_t ANSWER[1] = {UPD_EXIT + 0x40U};
    const image_header_t *stored = image_header(IMAGE_OTHER);
    uint32_t start = upd->config.cycles();
    image_code_t code = image_check_content(IMAGE_OTHER, &upd->header.manifest);

    upd->cycles = upd->config.cycles() - start;
    if (code == IMAGE_OK && !(image_port_write(IMAGE_OTHER, 0, &upd->header, sizeof upd->header) &&
                              !image_port_damaged(stored, sizeof *stored) &&
                              memcmp(stored, &upd->header, sizeof *stored) == 0 &&
                              image_set_mark(IMAGE_OTHER, IMAGE_COMPLETE))) {
        code = IMAGE_FAILED;
    }
    if (code != IMAGE_OK) {
        reject(upd, UPD_EXIT, code, now_us);
        return;
    }
    upd->rejected[IMAGE_OK]++;
    upd->phase = UPD_READY;
    report(upd, "COMPLETE", IMAGE_OK, now_us);
    respond(upd, ANSWER, sizeof ANSWER);
}

static void activate(upd_t *upd, const uint8_t *msg, size_t len, uint32_t now_us)
{
    static const uint8_t ANSWER[4] = {UPD_ACTIVATE + 0x40U, 0x01, 0xF0, 0x01};
    image_code_t code = upd->config.may_restart();

    if (len != sizeof ACTIVATE || memcmp(msg, ACTIVATE, sizeof ACTIVATE) != 0) {
        refuse(upd, UPD_ACTIVATE, IMAGE_BAD_LENGTH);
    } else if (upd->phase == UPD_RESTARTING) {
        respond(upd, ANSWER, sizeof ANSWER);
    } else if (upd->phase != UPD_READY) {
        refuse(upd, UPD_ACTIVATE, IMAGE_SEQUENCE);
    } else if (code != IMAGE_OK) {
        refuse(upd, UPD_ACTIVATE, code);
    } else if (!image_set_mark(IMAGE_OTHER, IMAGE_ACTIVATED)) {
        upd->phase = UPD_IDLE; /* A second try could not write it either */
        refuse(upd, UPD_ACTIVATE, IMAGE_FAILED);
    } else {
        upd->phase = UPD_RESTARTING;
        upd->since = now_us;
        report(upd, "ACTIVATED", IMAGE_OK, now_us);
        respond(upd, ANSWER, sizeof ANSWER);
    }
}

/* The request is at message(upd). */
static void serve(upd_t *upd, size_t len, uint32_t now_us)
{
    const uint8_t *msg = message(upd);

    if (upd->phase != UPD_RESTARTING) {
        upd->since = now_us;
    } else if (msg[0] != UPD_ACTIVATE) {
        refuse(upd, msg[0], IMAGE_BUSY);
        return;
    }
    switch (msg[0]) {
        case UPD_DOWNLOAD: start_download(upd, msg, len, now_us); break;
        case UPD_DATA: take_block(upd, msg, len); break;
        case UPD_EXIT: finish_download(upd, len); break;
        case UPD_ACTIVATE: activate(upd, msg, len, now_us); break;
        default: refuse(upd, msg[0], IMAGE_BAD_LENGTH); break;
    }
}

/* Works on a request; nothing else may use the work buffer. */
static bool serving(const upd_t *upd)
{
    return upd->phase == UPD_CHECKING || upd->phase == UPD_ERASING || upd->phase == UPD_WRITING ||
           upd->phase == UPD_VERIFYING;
}

static void poll_server(upd_t *upd, uint32_t now_us)
{
    switch (upd->phase) {
        case UPD_CHECKING: poll_check(upd, now_us); break;
        case UPD_ERASING: poll_erase(upd, now_us); break;
        case UPD_WRITING: poll_write(upd, now_us); break;
        case UPD_VERIFYING: poll_verify(upd, now_us); break;
        case UPD_RESTARTING:
            if (now_us - upd->since >= UPD_RESTART_US) {
                upd->config.restart();
            }
            break;
        case UPD_RECEIVING:
        case UPD_READY:
            if (now_us - upd->since >= UPD_IDLE_US) {
                upd->phase = UPD_IDLE;
            }
            break;
        default: break;
    }
}

/* --- Gateway --- */

static void end_request(upd_t *upd, char from, const uint8_t *answer, size_t len)
{
    upd->gateway = GW_IDLE;
    upd->config.answer(from, answer, len);
}

static void end_with(upd_t *upd, uint8_t uds, image_code_t code)
{
    const uint8_t answer[4] = {UPD_NEGATIVE, message(upd)[0], uds, (uint8_t)code};

    end_request(upd, 'A', answer, sizeof answer);
}

static void forward(upd_t *upd, uint32_t now_us)
{
    if (upd->target == 'A') {
        upd->gateway = GW_WAITING;
        serve(upd, upd->request_len, now_us);
    } else if (hs_session(upd->config.hs) == NULL) {
        end_with(upd, 0x22, IMAGE_NO_SESSION);
    } else if (message(upd)[0] == UPD_ACTIVATE && upd->config.may_restart() != IMAGE_OK) {
        end_with(upd, 0x22, upd->config.may_restart()); /* Node B asks itself again */
    } else if (!hs_uses_link(upd->config.hs) && isotp_tx_status(upd->config.tp) != ISOTP_BUSY &&
               send_sealed(upd, message(upd), upd->request_len, now_us)) {
        upd->gateway = GW_WAITING;
        upd->gateway_since = now_us;
    }
}

static void poll_gateway(upd_t *upd, uint32_t now_us)
{
    if (upd->gateway == GW_SENDING) {
        forward(upd, now_us);
    }
    if (upd->gateway == GW_FILLING && now_us - upd->gateway_since >= UPD_CLI_US) {
        upd->gateway = GW_IDLE;
    } else if ((upd->gateway == GW_SENDING || (upd->gateway == GW_WAITING && upd->target == 'B')) &&
               now_us - upd->gateway_since >= UPD_ANSWER_US) {
        end_with(upd, 0x10, IMAGE_TIMEOUT);
    }
}

static upd_cli_answer_t cli_answer(upd_t *upd, bool ok, const char *state)
{
    if (!ok && upd->gateway == GW_FILLING) {
        upd->gateway = GW_IDLE;
    }
    return (upd_cli_answer_t){.ok = ok, .state = state, .received = upd->request_len};
}

upd_cli_answer_t upd_cli(upd_t *upd, const char *args, uint32_t now_us)
{
    uint8_t expected[KDF_HASH_BYTES];
    uint8_t actual[KDF_HASH_BYTES];
    kdf_part_t part;
    uint32_t offset;
    size_t n;

    if (!is_a(upd)) {
        return cli_answer(upd, false, "NOT_GATEWAY");
    }
    if (upd->gateway == GW_SENDING || upd->gateway == GW_WAITING || serving(upd)) {
        return cli_answer(upd, false, "BUSY");
    }
    if (parse_word(&args, "BEGIN")) {
        bool b = parse_word(&args, "B");

        if (!b && !parse_word(&args, "A")) {
            return cli_answer(upd, false, "WRONG_NODE");
        }
        upd->target = b ? 'B' : 'A';
        upd->request_len = 0;
        upd->gateway_since = now_us;
        upd->gateway = GW_FILLING;
        return cli_answer(upd, true, "OK");
    }
    if (upd->gateway != GW_FILLING) {
        return cli_answer(upd, false, "NOT_STARTED");
    }
    upd->gateway_since = now_us;
    if (parse_word(&args, "DATA")) {
        uint32_t left = UPD_MAX_REQUEST - upd->request_len;

        if (!parse_uint(&args, UPD_MAX_REQUEST, &offset) || offset != upd->request_len) {
            return cli_answer(upd, false, "BAD_OFFSET");
        }
        n = parse_hex(args, message(upd) + offset, left < CLI_CHUNK ? left : CLI_CHUNK);
        upd->request_len += (uint32_t)n;
        return cli_answer(upd, n > 0U, n > 0U ? "OK" : "BAD_DATA");
    }
    if (parse_word(&args, "SEND")) {
        part = (kdf_part_t){message(upd), upd->request_len};
        if (upd->request_len == 0U || parse_hex(args, expected, sizeof expected) != sizeof expected ||
            !kdf_sha256(&part, 1U, actual) || !secmem_equal(actual, expected, sizeof actual)) {
            return cli_answer(upd, false, "BAD_HASH");
        }
        upd->gateway = GW_SENDING;
        return cli_answer(upd, true, "OK");
    }
    return cli_answer(upd, false, "UNKNOWN");
}

/* --- Both --- */

static bool is_answer(uint8_t type)
{
    return type == UPD_NEGATIVE || type == UPD_ACTIVATE + 0x40 || type == UPD_DOWNLOAD + 0x40 ||
           type == UPD_DATA + 0x40 || type == UPD_EXIT + 0x40;
}

bool upd_receive(upd_t *upd, const uint8_t *msg, size_t len, uint32_t now_us)
{
    size_t body;

    if (msg[0] < UPD_ACTIVATE) {
        return false;
    }
    if (is_a(upd)) {
        body = is_answer(msg[0]) && len <= UPD_MAX_ANSWER + UPD_SEAL_BYTES ? open_sealed(upd, msg, len) : 0U;
        if (body > 0U && upd->gateway == GW_WAITING && upd->target == 'B') {
            end_request(upd, 'B', msg, body);
        }
    } else if (!is_answer(msg[0]) && !serving(upd) && len <= UPD_MAX_REQUEST + UPD_SEAL_BYTES) {
        memcpy(message(upd), msg, len);
        body = open_sealed(upd, message(upd), len);
        if (body > 0U) {
            upd->answer_len = 0; /* An answer still waiting belongs to a request that was given up */
            serve(upd, body, now_us);
        }
    }
    return true;
}

static void poll_answer(upd_t *upd, uint32_t now_us)
{
    if (upd->answer_len == 0U) {
        return;
    }
    if (is_a(upd)) {
        uint32_t len = upd->answer_len;

        upd->answer_len = 0;
        end_request(upd, 'A', upd->answer, len);
    } else if (hs_session(upd->config.hs) == NULL) {
        upd->answer_len = 0;
    } else if (!hs_uses_link(upd->config.hs) && isotp_tx_status(upd->config.tp) != ISOTP_BUSY &&
               send_sealed(upd, upd->answer, upd->answer_len, now_us)) {
        upd->answer_len = 0;
    }
}

void upd_poll(upd_t *upd, uint32_t now_us)
{
    poll_gateway(upd, now_us);
    poll_server(upd, now_us);
    poll_answer(upd, now_us);
}

void upd_session_changed(upd_t *upd)
{
    upd->sent_counter = 0;
    upd->seen_counter = 0;
}

void upd_confirm(upd_t *upd)
{
    upd_running_t running = upd_running();

    if (running.version == 0U) {
        return;
    }
    if (!running.confirmed) {
        if (!image_set_mark(IMAGE_RUNNING, IMAGE_CONFIRMED)) {
            return; /* The watchdog brings the previous image back */
        }
        upd->header = *image_header(IMAGE_RUNNING);
        upd->cycles = 0;
        report(upd, "CONFIRMED", IMAGE_OK, upd->started);
    }
    /* Also for an image that was confirmed before: it may have lost its power just here. */
    (void)image_raise_security(running.security);
}

upd_running_t upd_running(void)
{
    const image_header_t *header = image_header(IMAGE_RUNNING);
    bool known = image_mark(IMAGE_RUNNING, IMAGE_COMPLETE) == IMAGE_SET;

    return (upd_running_t){.version = known ? header->manifest.version : 0U,
                           .security = known ? header->manifest.security : 0U,
                           .least_security = image_least_security(),
                           .confirmed = known && image_mark(IMAGE_RUNNING, IMAGE_CONFIRMED) == IMAGE_SET};
}

void upd_progress(const upd_t *upd, uint32_t *received, uint32_t *size)
{
    bool active = upd->phase != UPD_IDLE;

    *received = active ? upd->received : 0U;
    *size = active ? upd->header.manifest.size : 0U;
}

uint32_t upd_verdicts(const upd_t *upd, image_code_t code)
{
    return upd->rejected[code];
}

void upd_reset_counters(upd_t *upd)
{
    memset(upd->rejected, 0, sizeof upd->rejected);
}

void upd_init(upd_t *upd, const upd_config_t *config)
{
    memset(upd, 0, sizeof *upd);
    upd->config = *config;
}
