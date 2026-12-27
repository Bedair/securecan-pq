/* Firmware update: PC, node A as gateway, and both nodes' servers over a simulated bus, with real ISO-TP, CMAC and
 * LMS check, and flash that can lose power at any write. The handshake is a stand-in: only its session key counts. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "boot.h"
#include "check.h"
#include "fake_slots.h"
#include "sha256_sw.h"
#include "update.h"

#define STEP_US  50U
#define FRAME_US 350U
#define SECURITY 2U

enum { A, B };

static upd_t upd[2];
static isotp_t tp[2];
static can_frame_t queued[2];
static bool pending[2];
static hs_t hs[2]; /* Only its address is used */
static cmac_hw_t session_key;
static bool has_session = true;
static uint32_t now = UINT32_MAX - 300000U; /* The clock wraps during the first test */
static uint32_t bus_free_at;
static int sending = -1;
static image_code_t standstill[2];
static bool restarted[2];
static upd_event_t last_event[2];
static struct {
    bool there;
    char from;
    uint8_t data[8];
    size_t len;
} answer;
static uint32_t messages[2];
static uint32_t lose_message[2];   /* Counted from now: this one of the node's messages does not arrive */
static uint32_t change_message[2]; /* This one arrives changed */
static uint32_t change_at;         /* Counted from its end */
static uint8_t recorded[ISOTP_MAX_MESSAGE];
static size_t recorded_len;

/* --- Stand-ins for lib/handshake --- */

const cmac_hw_t *hs_session(const hs_t *h)
{
    (void)h;
    return has_session ? &session_key : NULL;
}
bool hs_uses_link(const hs_t *h)
{
    (void)h;
    return false;
}

/* --- Nodes and bus --- */

static uint32_t cycles(void) { return now * 144U; }
static bool send_from(int n, const can_frame_t *f)
{
    if (pending[n]) {
        return false;
    }
    queued[n] = *f;
    pending[n] = true;
    return true;
}
static bool send_a(const can_frame_t *f) { return send_from(A, f); }
static bool send_b(const can_frame_t *f) { return send_from(B, f); }
static bool idle_a(void) { return !pending[A]; }
static bool idle_b(void) { return !pending[B]; }
static image_code_t may_restart(void) { return standstill[fake_node]; }
static void restart(void) { restarted[fake_node] = true; }
static void on_event(const upd_event_t *e) { last_event[fake_node] = *e; }
static void on_answer(char from, const uint8_t *data, size_t len)
{
    CHECK(fake_node == A && len <= sizeof answer.data && !answer.there);
    answer.there = true;
    answer.from = from;
    answer.len = len;
    memcpy(answer.data, data, len);
}

static void init_node(int n)
{
    isotp_init(&tp[n], &(isotp_config_t){.send = n == A ? send_a : send_b,
                                         .tx_idle = n == A ? idle_a : idle_b,
                                         .tx_id = n == A ? 0x700U : 0x701U,
                                         .rx_id = n == A ? 0x701U : 0x700U});
    upd_init(&upd[n], &(upd_config_t){.node = n == A ? 'A' : 'B', .hs = &hs[n], .tp = &tp[n], .hash = sha256_sw,
                                      .cycles = cycles, .may_restart = may_restart, .restart = restart,
                                      .event = on_event, .answer = on_answer});
    restarted[n] = false;
}

static void step(void)
{
    now += STEP_US;
    if (sending >= 0 && (int32_t)(now - bus_free_at) >= 0) {
        int to = 1 - sending;
        pending[sending] = false;
        fake_node = to;
        CHECK(isotp_handle_frame(&tp[to], &queued[sending], now));
        sending = -1;
    }
    if (sending < 0) {
        sending = pending[A] ? A : pending[B] ? B : -1;
        bus_free_at = now + FRAME_US;
    }
    for (int n = 0; n < 2; n++) {
        size_t len;
        const uint8_t *msg = isotp_received(&tp[n], &len);

        fake_node = n;
        if (msg != NULL) {
            int from = 1 - n;
            uint8_t copy[ISOTP_MAX_MESSAGE];

            messages[from]++;
            memcpy(copy, msg, len);
            memcpy(recorded, msg, len);
            recorded_len = len;
            if (messages[from] == change_message[from]) {
                copy[len - 1U - change_at] ^= 0x40U;
            }
            if (messages[from] != lose_message[from]) {
                CHECK(upd_receive(&upd[n], copy, len, now));
            }
            isotp_release(&tp[n], now);
        }
        if (!fake[n].cut) {
            upd_poll(&upd[n], now);
        }
        isotp_poll(&tp[n], now);
    }
}

static void run_for(uint32_t us)
{
    for (uint32_t i = 0; i < us / STEP_US; i++) {
        step();
    }
}

/* --- PC --- */

static upd_cli_answer_t cli(const char *text)
{
    fake_node = A;
    return upd_cli(&upd[A], text, now);
}

static bool hand_over(char target, const uint8_t *msg, size_t len, bool good_hash)
{
    char text[200];
    uint8_t hash[KDF_HASH_BYTES];
    int n = sprintf(text, "BEGIN %c", target);

    if (!cli(text).ok) {
        return false;
    }
    for (size_t at = 0; at < len; at += 64U) {
        n = sprintf(text, "DATA %u ", (unsigned)at);
        for (size_t i = at; i < len && i < at + 64U; i++) {
            n += sprintf(text + n, "%02x", msg[i]);
        }
        upd_cli_answer_t a = cli(text);
        CHECK(a.ok && a.received == (at + 64U < len ? at + 64U : len));
    }
    CHECK(sha256_sw(&(kdf_part_t){msg, len}, 1, hash));
    hash[3] ^= good_hash ? 0U : 1U;
    n = sprintf(text, "SEND ");
    for (size_t i = 0; i < sizeof hash; i++) {
        n += sprintf(text + n, "%02x", hash[i]);
    }
    return cli(text).ok;
}

/* The node's verdict, as the PC sees it. */
static image_code_t request(char target, const uint8_t *msg, size_t len)
{
    answer.there = false;
    CHECK(hand_over(target, msg, len, true));
    for (uint32_t i = 0; !answer.there && i < 6000000U / STEP_US; i++) {
        step();
    }
    CHECK(answer.there);
    if (answer.data[0] != 0x7FU) {
        CHECK(answer.from == target && answer.data[0] == msg[0] + 0x40U);
        return IMAGE_OK;
    }
    CHECK(answer.len == 4U && answer.data[1] == msg[0]);
    return (image_code_t)answer.data[3];
}

static image_code_t ask_download(char target, const fake_image_t *image)
{
    uint8_t msg[1U + IMAGE_SIGNED_BYTES] = {0x34};

    memcpy(msg + 1, &image->header, IMAGE_SIGNED_BYTES);
    return request(target, msg, sizeof msg);
}

static image_code_t send_block(char target, const fake_image_t *image, uint32_t block)
{
    uint8_t msg[2U + 2048U] = {0x36, (uint8_t)(block + 1U)};
    uint32_t at = block * 2048U;
    uint32_t len = image->header.manifest.size - at < 2048U ? image->header.manifest.size - at : 2048U;

    memcpy(msg + 2, image->content + at, len);
    return request(target, msg, 2U + len);
}

static image_code_t ask_exit(char target) { return request(target, (const uint8_t[]){0x37}, 1); }
static image_code_t ask_activate(char target)
{
    return request(target, (const uint8_t[]){0x31, 1, 0xF0, 1}, 4);
}

static uint32_t blocks_of(const fake_image_t *image) { return (image->header.manifest.size + 2047U) / 2048U; }

static image_code_t download(char target, const fake_image_t *image)
{
    image_code_t code = ask_download(target, image);

    for (uint32_t i = 0; code == IMAGE_OK && i < blocks_of(image); i++) {
        code = send_block(target, image, i);
    }
    return code == IMAGE_OK ? ask_exit(target) : code;
}

/* --- Tests --- */

static fake_image_t first, second;

static void set_up(void)
{
    static const uint8_t key[32] = {7};

    CHECK(cmac_hw_init(&session_key, key));
    has_session = true;
    for (int n = 0; n < 2; n++) {
        fake_reset(n, 'F');
        fake_make(&first, n == A ? 'A' : 'B', 10, SECURITY, 4000);
        fake_install(n, IMAGE_RUNNING, &first, IMAGE_CONFIRMED);
        fake_node = n;
        CHECK(image_raise_security(SECURITY));
        fake[n].operations = 0;
        standstill[n] = IMAGE_OK;
        pending[n] = false;
        messages[n] = lose_message[n] = change_message[n] = 0;
        init_node(n);
    }
    sending = -1;
}

static void idle(void) {}

/* What the bootloader makes of the node's flash: the version it starts. */
static uint32_t reboot(int n, bool *trial)
{
    fake_node = n;
    fake_power_on(n);
    for (;;) {
        boot_choice_t c = boot_choose(n == A ? 'A' : 'B', true, sha256_sw, idle);

        CHECK(c.action != BOOT_NOTHING);
        if (c.action == BOOT_START) {
            *trial = c.trial;
            init_node(n);
            upd_session_changed(&upd[1 - n]); /* The restart ended the session */
            return upd_running().version;
        }
        fake[n].running = 1U - fake[n].running;
    }
}

static void test_update(char target)
{
    int n = target - 'A';
    bool trial;
    uint32_t received, size;
    static uint8_t running[FAKE_SLOT_BYTES];

    set_up();
    fake_make(&second, target, 11, SECURITY + 1U, 60000);
    memcpy(running, fake[n].slot[0], sizeof running);
    CHECK(ask_download(target, &second) == IMAGE_OK);
    CHECK(answer.len == 4U && answer.data[1] == 0x20U && answer.data[2] == 8U && answer.data[3] == 0U);
    CHECK(send_block(target, &second, 0) == IMAGE_OK && answer.len == 2U && answer.data[1] == 1U);
    upd_progress(&upd[n], &received, &size);
    CHECK(received == 2048U && size == 60000U);
    CHECK(download(target, &second) == IMAGE_OK && upd_verdicts(&upd[n], IMAGE_OK) == 1U);
    CHECK(strcmp(last_event[n].state, "COMPLETE") == 0 && last_event[n].version == 11U);
    CHECK(ask_exit(target) == IMAGE_OK && upd_verdicts(&upd[n], IMAGE_OK) == 1U); /* Asked again */
    CHECK(reboot(n, &trial) == 10U); /* Complete, but not activated */
    CHECK(ask_activate(target) == IMAGE_SEQUENCE);
    CHECK(download(target, &second) == IMAGE_OK);

    /* Only at standstill, on both nodes */
    standstill[A] = IMAGE_NOT_STANDSTILL;
    CHECK(ask_activate(target) == IMAGE_NOT_STANDSTILL && answer.data[2] == 0x22U && answer.from == 'A');
    standstill[A] = IMAGE_OK;
    standstill[n] = IMAGE_BUSY;
    CHECK(ask_activate(target) == IMAGE_BUSY);
    standstill[n] = IMAGE_NOT_STANDSTILL;
    CHECK(ask_activate(target) == IMAGE_NOT_STANDSTILL && !restarted[n]);
    CHECK(memcmp(running, fake[n].slot[0], sizeof running) == 0); /* Untouched to the end */
    standstill[n] = IMAGE_OK;
    CHECK(ask_activate(target) == IMAGE_OK && !restarted[n]);
    CHECK(ask_exit(target) == IMAGE_BUSY && ask_activate(target) == IMAGE_OK);
    run_for(UPD_RESTART_US + 1000U);
    CHECK(restarted[n]);

    /* On trial: nothing can be downloaded, because the other slot is still needed. */
    CHECK(reboot(n, &trial) == 11U && trial);
    fake_make(&second, target, 12, SECURITY + 1U, 5008);
    CHECK(ask_download(target, &second) == IMAGE_TRIAL && image_least_security() == SECURITY);
    fake_node = n;
    upd_confirm(&upd[n]);
    CHECK(strcmp(last_event[n].state, "CONFIRMED") == 0 && upd_running().confirmed);
    CHECK(image_least_security() == SECURITY + 1U);
    uint32_t operations = fake[n].operations;
    upd_confirm(&upd[n]);
    CHECK(fake[n].operations == operations);
    CHECK(reboot(n, &trial) == 11U && !trial);

    /* Back into the other bank, and a try that is not confirmed */
    CHECK(download(target, &second) == IMAGE_OK && ask_activate(target) == IMAGE_OK);
    CHECK(reboot(n, &trial) == 12U && trial && reboot(n, &trial) == 11U && !trial);
    CHECK(download(target, &second) == IMAGE_OK); /* The same version may try again */
}

static void test_rejected(char target)
{
    int n = target - 'A';
    char peer = target == 'A' ? 'B' : 'A';
    bool trial;

    set_up();
    fake_make(&second, target, 11, SECURITY, 6000);
    for (size_t i = 0; i < sizeof(image_manifest_t); i++) {
        ((uint8_t *)&second.header)[i] ^= 1U;
        CHECK(ask_download(target, &second) != IMAGE_OK);
        ((uint8_t *)&second.header)[i] ^= 1U;
    }
    for (size_t i = 0; i < LMS_HSS_H15_W8_BYTES; i += 97U) {
        second.header.signature[i] ^= 1U;
        CHECK(ask_download(target, &second) == IMAGE_BAD_SIGNATURE);
        second.header.signature[i] ^= 1U;
    }
    memset(second.header.signature, 0, sizeof second.header.signature);
    CHECK(ask_download(target, &second) == IMAGE_BAD_SIGNATURE);
    /* Without a signature, or a byte short */
    uint8_t msg[1U + IMAGE_SIGNED_BYTES] = {0x34};
    memcpy(msg + 1, &second.header, IMAGE_SIGNED_BYTES);
    CHECK(request(target, msg, 1U + sizeof(image_manifest_t)) == IMAGE_BAD_LENGTH);
    CHECK(request(target, msg, IMAGE_SIGNED_BYTES) == IMAGE_BAD_LENGTH && request(target, msg, 1) == IMAGE_BAD_LENGTH);

    /* Genuine signatures on what this node must not run */
    upd_reset_counters(&upd[n]);
    fake_make(&second, peer, 11, SECURITY, 6000);
    CHECK(ask_download(target, &second) == IMAGE_WRONG_NODE && upd_verdicts(&upd[n], IMAGE_WRONG_NODE) == 1U);
    fake_make(&second, target, 11, SECURITY - 1U, 6000);
    CHECK(ask_download(target, &second) == IMAGE_ROLLBACK && upd_verdicts(&upd[n], IMAGE_ROLLBACK) == 1U);
    fake_make(&second, target, 10, SECURITY, 6000);
    CHECK(ask_download(target, &second) == IMAGE_OLD_VERSION);
    fake_make(&second, target, 11, SECURITY, 6000);
    second.header.manifest.hardware++;
    fake_sign(&second);
    CHECK(ask_download(target, &second) == IMAGE_WRONG_HARDWARE);
    CHECK(fake[n].operations == 0U); /* The flash was not touched for any of them */
    CHECK(strcmp(last_event[n].state, "REJECTED") == 0);
    fake[n].anchor[20] ^= 1U;
    fake_make(&second, target, 11, SECURITY, 6000);
    CHECK(ask_download(target, &second) == IMAGE_NO_ANCHOR);
    fake[n].anchor[20] ^= 1U;

    /* One byte of the image changed, in the first, a middle and the last block */
    static const uint32_t places[] = {0, 3000, 5999};
    for (size_t i = 0; i < 3U; i++) {
        second.content[places[i]] ^= 1U;
        CHECK(download(target, &second) == IMAGE_BAD_IMAGE && ask_activate(target) == IMAGE_SEQUENCE);
        CHECK(reboot(n, &trial) == 10U);
        second.content[places[i]] ^= 1U;
    }
    /* Cut short: the last block missing, or shorter */
    CHECK(ask_download(target, &second) == IMAGE_OK && send_block(target, &second, 0) == IMAGE_OK);
    CHECK(ask_exit(target) == IMAGE_SEQUENCE && ask_activate(target) == IMAGE_SEQUENCE);
    CHECK(send_block(target, &second, 1) == IMAGE_OK);
    uint8_t block[2U + 1904U] = {0x36, 3};
    memcpy(block + 2, second.content + 4096, 1904);
    CHECK(request(target, block, sizeof block - 16U) == IMAGE_BAD_LENGTH);
    CHECK(ask_exit(target) == IMAGE_SEQUENCE && reboot(n, &trial) == 10U);
    CHECK(download(target, &second) == IMAGE_OK && ask_activate(target) == IMAGE_OK && reboot(n, &trial) == 11U);
}

static void test_sequence(char target)
{
    int n = target - 'A';

    set_up();
    fake_make(&second, target, 11, SECURITY, 6000);
    CHECK(send_block(target, &second, 0) == IMAGE_SEQUENCE && ask_exit(target) == IMAGE_SEQUENCE);
    CHECK(ask_download(target, &second) == IMAGE_OK);
    CHECK(send_block(target, &second, 1) == IMAGE_BAD_BLOCK);
    CHECK(send_block(target, &second, 0) == IMAGE_OK);
    uint32_t operations = fake[n].operations;
    CHECK(send_block(target, &second, 0) == IMAGE_OK && fake[n].operations == operations); /* Written once */
    CHECK(send_block(target, &second, 2) == IMAGE_BAD_BLOCK && answer.data[2] == 0x73U);
    CHECK(send_block(target, &second, 1) == IMAGE_OK && send_block(target, &second, 2) == IMAGE_OK);
    CHECK(request(target, (const uint8_t[]){0x36, 4}, 2) == IMAGE_BAD_BLOCK); /* Nothing is missing any more */
    CHECK(request(target, (const uint8_t[]){0x37, 0}, 2) == IMAGE_BAD_LENGTH);
    CHECK(request(target, (const uint8_t[]){0x36}, 1) == IMAGE_SEQUENCE);
    CHECK(request(target, (const uint8_t[]){0x99, 1}, 2) == IMAGE_BAD_LENGTH);
    CHECK(ask_exit(target) == IMAGE_OK);
    CHECK(request(target, (const uint8_t[]){0x31, 1, 0xF0, 2}, 4) == IMAGE_BAD_LENGTH);
    /* Given up after a pause */
    CHECK(ask_download(target, &second) == IMAGE_OK);
    run_for(UPD_IDLE_US - 100000U); /* The block needs time on the bus */
    CHECK(send_block(target, &second, 0) == IMAGE_OK);
    run_for(UPD_IDLE_US + 1000U);
    CHECK(send_block(target, &second, 1) == IMAGE_SEQUENCE);
    /* A flash that fails: at each operation of a download */
    CHECK(download(target, &second) == IMAGE_OK);
    operations = fake[n].operations;
    CHECK(download(target, &second) == IMAGE_OK);
    operations = fake[n].operations - operations;
    for (uint32_t i = 1; i <= operations; i++) {
        fake[n].fail_at = fake[n].operations + i;
        CHECK(download(target, &second) == IMAGE_FAILED && ask_activate(target) == IMAGE_SEQUENCE);
    }
    /* More than 255 blocks do not occur: IMAGE_MAX_BYTES is 96 of them. */
    CHECK(IMAGE_MAX_BYTES / UPD_BLOCK_BYTES < 255U);
}

/* The bus is hostile: node B believes only what node A sealed, once, in this session, and the other way round. */
static void test_seal(void)
{
    static uint8_t old[ISOTP_MAX_MESSAGE];
    size_t old_len;

    set_up();
    fake_make(&second, 'B', 11, SECURITY, 6000);
    CHECK(ask_download('B', &second) == IMAGE_OK);
    for (int from = 0; from < 2; from++) { /* A request, then an answer, that somebody changed: tag, counter, body */
        for (change_at = 0; change_at < 14U; change_at++) {
            CHECK(ask_download('B', &second) == IMAGE_OK); /* The time-outs would add up to more than its limit */
            change_message[from] = messages[from] + 1U;
            CHECK(send_block('B', &second, 0) == IMAGE_TIMEOUT);
        }
    }
    lose_message[A] = messages[A] + 1U;
    CHECK(send_block('B', &second, 0) == IMAGE_TIMEOUT);
    lose_message[B] = messages[B] + 1U;
    CHECK(send_block('B', &second, 0) == IMAGE_TIMEOUT && send_block('B', &second, 0) == IMAGE_OK);

    /* Replayed */
    lose_message[B] = messages[B] + 1U; /* So that the recorded message is the request */
    answer.there = false;
    CHECK(hand_over('B', (const uint8_t[]){0x37}, 1, true));
    while (messages[A] == 0U || recorded[0] != 0x37U) {
        step();
    }
    memcpy(old, recorded, recorded_len);
    old_len = recorded_len;
    CHECK(old_len == 13U);
    run_for(100000);
    uint32_t sent = messages[B];
    fake_node = B;
    CHECK(upd_receive(&upd[B], old, old_len, now));
    run_for(100000);
    CHECK(messages[B] == sent); /* No answer */
    run_for(UPD_ANSWER_US);
    /* Its own answer sent back to B, and requests to A */
    fake_node = A;
    CHECK(upd_receive(&upd[A], old, old_len, now));
    fake_node = B;
    CHECK(upd_receive(&upd[B], (const uint8_t[]){0x77}, 1, now));
    CHECK(upd_receive(&upd[B], (const uint8_t[]){0x37, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}, 12, now));
    CHECK(!upd_receive(&upd[B], (const uint8_t[]){0x07}, 1, now)); /* A key rotation's */

    /* A new session starts the counters again; without one nothing goes out. */
    upd_session_changed(&upd[A]);
    upd_session_changed(&upd[B]);
    CHECK(send_block('B', &second, 1) == IMAGE_OK);
    has_session = false;
    CHECK(send_block('B', &second, 2) == IMAGE_NO_SESSION);
    has_session = true;
    CHECK(send_block('B', &second, 2) == IMAGE_OK && ask_exit('B') == IMAGE_OK);
}

/* A second request while node B still works on the first: made here from the description, not with the gateway. */
static void test_overlap(void)
{
    static uint8_t sealed[17U + 2050U + 12U];
    uint8_t *msg = sealed + 17;
    uint32_t counter;

    set_up();
    fake_make(&second, 'B', 11, SECURITY, 6000);
    CHECK(ask_download('B', &second) == IMAGE_OK); /* Counter 1 */
    for (uint32_t block = 0; block < 3U; block++) {
        uint32_t len = block < 2U ? 2048U : 1904U;

        for (uint32_t twice = 0; twice < 2U; twice++) {
            counter = 2U + 2U * block + twice;
            memcpy(sealed, "SecureCAN-PQ updA", 17);
            msg[0] = 0x36;
            msg[1] = (uint8_t)(block + 1U + twice);
            memcpy(msg + 2, second.content + 2048U * block, len);
            memset(msg + 2, twice ? 0xEE : msg[2], 1);
            memcpy(msg + 2U + len, (const uint8_t[]){(uint8_t)counter, 0, 0, 0}, 4);
            CHECK(cmac_hw_sign(&session_key, sealed, 17U + 2U + len + 4U, msg + 2U + len + 4U, 8));
            fake_node = B;
            CHECK(upd_receive(&upd[B], msg, 2U + len + 12U, now));
        }
        run_for(20000);
        uint32_t received, size;
        upd_progress(&upd[B], &received, &size);
        CHECK(received == 2048U * block + len);
    }
    CHECK(memcmp(fake[B].slot[1] + IMAGE_AT, second.content, 6000) == 0);
}

static void test_cli(void)
{
    static const uint8_t msg[100] = {0x37};
    char text[300] = "DATA 0 ";

    set_up();
    fake_node = B;
    CHECK(strcmp(upd_cli(&upd[B], "BEGIN B", now).state, "NOT_GATEWAY") == 0);
    CHECK(strcmp(cli("BEGIN C").state, "WRONG_NODE") == 0 && strcmp(cli("DATA 0 00").state, "NOT_STARTED") == 0);
    CHECK(cli("BEGIN A").ok && strcmp(cli("DATA 1 00").state, "BAD_OFFSET") == 0);
    CHECK(strcmp(cli("DATA 0 00").state, "NOT_STARTED") == 0); /* An error ends the request */
    CHECK(cli("BEGIN A").ok && strcmp(cli("DATA 0 0").state, "BAD_DATA") == 0);
    CHECK(cli("BEGIN A").ok && strcmp(cli("SEND 00").state, "BAD_HASH") == 0);
    CHECK(cli("BEGIN A").ok && strcmp(cli("NONSENSE").state, "UNKNOWN") == 0);
    memset(text + 7, '0', 130);
    text[137] = '\0';
    CHECK(cli("BEGIN A").ok && strcmp(cli(text).state, "BAD_DATA") == 0); /* 65 bytes */
    CHECK(!hand_over('A', msg, sizeof msg, false));
    /* No more than the buffer holds */
    CHECK(cli("BEGIN A").ok);
    for (uint32_t at = 0; at < 2048U; at += 64U) {
        int n = sprintf(text, "DATA %u ", at);
        memset(text + n, '1', 128);
        text[n + 128] = '\0';
        CHECK(cli(text).ok);
    }
    CHECK(strcmp(cli("DATA 2048 010203").state, "BAD_DATA") == 0);
    /* Forgotten after a pause; busy while a request is under way */
    CHECK(cli("BEGIN A").ok);
    run_for(UPD_CLI_US + 1000U);
    CHECK(strcmp(cli("DATA 0 00").state, "NOT_STARTED") == 0);
    CHECK(hand_over('B', msg, 1, true) && strcmp(cli("BEGIN A").state, "BUSY") == 0);
    answer.there = false;
    run_for(100000);
    CHECK(answer.there);
}

static bool level(void)
{
    return image_logged_security(IMAGE_RUNNING) == image_logged_security(IMAGE_OTHER);
}

/* The power fails at every write and erase of a download, of the activation and of the confirmation. */
static void test_power(char target)
{
    int n = target - 'A';
    bool trial;
    uint32_t total;

    set_up();
    fake_make(&second, target, 11, SECURITY + 1U, 6000);
    CHECK(download(target, &second) == IMAGE_OK && ask_activate(target) == IMAGE_OK);
    CHECK(reboot(n, &trial) == 11U && trial);
    upd_confirm(&upd[n]);
    total = fake[n].operations;
    CHECK(total >= 10U && level());
    for (uint32_t cut = 1; cut <= total; cut++) {
        uint32_t version = 0;

        set_up();
        fake[n].cut_at = cut;
        fake_make(&second, target, 11, SECURITY + 1U, 6000);
        /* Node A asks for itself, or gets no answer from B: either way the update ends here. */
        if (target == 'B') {
            (void)(download(target, &second) == IMAGE_OK && ask_activate(target));
        } else {
            uint8_t msg[1U + IMAGE_SIGNED_BYTES] = {0x34};
            memcpy(msg + 1, &second.header, IMAGE_SIGNED_BYTES);
            answer.there = false;
            CHECK(hand_over('A', msg, sizeof msg, true));
            run_for(200000);
            for (uint32_t i = 0; i < blocks_of(&second) && !fake[n].cut; i++) {
                uint8_t block[2050] = {0x36, (uint8_t)(i + 1U)};
                uint32_t len = 6000U - i * 2048U < 2048U ? 6000U - i * 2048U : 2048U;
                memcpy(block + 2, second.content + i * 2048U, len);
                answer.there = false;
                CHECK(hand_over('A', block, 2U + len, true));
                run_for(20000);
            }
            if (!fake[n].cut) {
                answer.there = false;
                CHECK(hand_over('A', (const uint8_t[]){0x37}, 1, true));
                run_for(20000);
            }
            if (!fake[n].cut) {
                answer.there = false;
                CHECK(hand_over('A', (const uint8_t[]){0x31, 1, 0xF0, 1}, 4, true));
                run_for(20000);
            }
        }
        if (!fake[n].cut) { /* It comes later: in the bootloader or while confirming */
            uint32_t left = fake[n].cut_at;
            fake_node = n;
            fake[n].running = 1U; /* The swap itself is the hardware's */
            boot_choice_t c = boot_choose(target, true, sha256_sw, idle);
            CHECK(fake[n].cut_at == left);
            if (!fake[n].cut) {
                CHECK(c.action == BOOT_START && c.trial);
                init_node(n);
                upd_confirm(&upd[n]);
            }
        }
        CHECK(fake[n].cut);
        for (int i = 0; i < 3; i++) { /* Always an image, and after a try that did not end well the old one */
            version = reboot(n, &trial);
            CHECK(version == 10U || version == 11U);
        }
        CHECK(!trial);
        fake_node = n;
        /* Not committed for an image that did not stay; and level at the next start, before any confirmation */
        CHECK(version == 11U || image_least_security() == SECURITY);
        CHECK(image_level_security() && level());
        upd_confirm(&upd[n]);
        CHECK(level() && image_least_security() == (version == 11U ? SECURITY + 1U : SECURITY));
        if (version == 10U) { /* And the update can be done again */
            CHECK(download(target, &second) == IMAGE_OK && ask_activate(target) == IMAGE_OK);
            CHECK(reboot(n, &trial) == 11U);
        }
    }
}

int main(int argc, char **argv)
{
    const char *part = argc > 1 ? argv[1] : "";

    if (strcmp(part, "normal") == 0) {
        test_update('A');
        test_update('B');
        test_cli();
    } else if (strcmp(part, "rejected") == 0) {
        test_rejected('A');
        test_rejected('B');
    } else if (strcmp(part, "sequence") == 0) {
        test_sequence('A');
        test_sequence('B');
        test_seal();
        test_overlap();
    } else if (strcmp(part, "power") == 0) {
        test_power('A');
        test_power('B');
    } else {
        return 2;
    }
    return 0;
}
