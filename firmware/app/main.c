/* SecureCAN PQ - entry point, shared by both nodes. The build links node_a.c or node_b.c.
 *
 * Common to both: handshake, provisioning, commands, telemetry. What a node does with its session is
 * in node_a.c and node_b.c. */
#include <stddef.h>
#include <string.h>

#include "board.h"
#include "boot_info.h"
#include "can_link.h"
#include "cli.h"
#include "handshake.h"
#include "isotp.h"
#include "metrics.h"
#include "node.h"
#include "nvm.h"
#include "parse.h"
#include "port_cli.h"
#include "port_crypto.h"
#include "port_flash.h"
#include "prov.h"
#include "rotate.h"
#include "secoc.h"
#include "telemetry.h"
#include "trng.h"
#include "update.h"

#define REPORT_PERIOD_MS 250U
#define MAX_CUT_MS       120000U
#define MAX_RATE         10000U
#define KEYS_PERIOD_MS   1000U
#define MAX_RESET_MS     4000U
#define PUBLIC_PER_LINE  64U
#define PUBLIC_ROOM      (3U * TELEMETRY_MAX_LINE) /* Left for other lines while public keys are sent */
#define WATCHDOG_MS      2000U /* As in the bootloader, for a confirmed image */
#define LOAD_WINDOW_MS   5U /* Fits between two frames at 50 per second */

static isotp_t tp;
static hs_t hs;
static rot_t rot;
static upd_t upd;
static boot_info_t boot_info;
static bool fw_changed = true; /* Report it at once */
static bool confirmed; /* The running image; until then the watchdog runs down */
static bool keys_changed = true; /* Report them at once */
static uint32_t session_number; /* The one the node works with */
static uint32_t session_since_ms;
static metrics_load_t load;
static uint32_t longest_pass; /* Of the main loop, in cycles, since the last STATS */
static uint32_t cut_start_ms;
static uint32_t cut_ms; /* 0: not cut off */

/* --- Telemetry. Never pass key material here. --- */

static uint32_t to_us(uint32_t cycles)
{
    return cycles / (board_core_hz() / 1000000U);
}

/* One line per finished handshake attempt. */
static void report_handshake(const hs_report_t *r)
{
    static const char *const KEYS[] = {"tx1_us", "tx2_us", "tx3_us"};
    uint32_t bus_us = 0;

    telemetry_begin("hs");
    telemetry_uint("sess", r->session);
    telemetry_str("state", hs_result_name(r->result));
    telemetry_uint("tries", r->attempts);
    telemetry_uint("x25519_cyc", r->x25519_cycles);
    telemetry_uint("prepared", r->prepared ? 1U : 0U);
    telemetry_uint("encaps_cyc", r->encaps_cycles);
    telemetry_uint("decaps_cyc", r->decaps_cycles);
    telemetry_uint("hkdf_cyc", r->kdf_cycles);
    for (size_t i = 0; i < sizeof KEYS / sizeof KEYS[0]; i++) {
        bus_us += to_us(r->send_cycles[i]);
        telemetry_uint(KEYS[i], to_us(r->send_cycles[i]));
    }
    telemetry_uint("bus_us", bus_us);
    telemetry_uint("frames", r->frames);
    telemetry_uint("total_us", r->total_us);
    telemetry_uint("up_ms", board_millis());
    (void)telemetry_end();
}

static void report_cli(const char *command, bool ok, const char *state)
{
    telemetry_begin("cli");
    telemetry_str("cmd", command);
    telemetry_uint("ok", ok ? 1U : 0U);
    telemetry_str("state", state);
    (void)telemetry_end();
}

/* A step of a key rotation. */
static void report_rotation(const rot_event_t *e)
{
    const char node[2] = {e->node >= 'A' && e->node <= 'Z' ? e->node : '?', '\0'};

    telemetry_begin("rot");
    telemetry_str("state", e->state);
    telemetry_str("why", rot_code_name(e->code));
    telemetry_str("node", node);
    telemetry_uint("ver", e->version);
    telemetry_uint("keygen_cyc", e->keygen_cycles);
    telemetry_uint("verify_cyc", e->verify_cycles);
    telemetry_uint("verify_us", e->verify_us);
    telemetry_uint("commit_us", e->commit_us);
    telemetry_uint("total_us", e->total_us);
    (void)telemetry_end();
    keys_changed = true;
}

/* Key versions, and the certificates judged so far. */
static void report_keys(void)
{
    static const struct {
        const char *key;
        rot_code_t code;
    } VERDICTS[] = {{"cert_ok", ROT_OK},
                    {"bad_sig", ROT_BAD_SIGNATURE},
                    {"old_ver", ROT_OLD_VERSION},
                    {"wrong_node", ROT_WRONG_NODE}};
    uint32_t versions[2];
    uint32_t other = 0;

    rot_versions(&rot, versions);
    telemetry_begin("keys");
    telemetry_uint("va", versions[0]);
    telemetry_uint("vb", versions[1]);
    telemetry_uint("sets", rot_set_count(&rot));
    telemetry_uint("busy", rot_busy(&rot) ? 1U : 0U);
    for (size_t i = 0; i < sizeof VERDICTS / sizeof VERDICTS[0]; i++) {
        telemetry_uint(VERDICTS[i].key, rot_verdicts(&rot, VERDICTS[i].code));
        other -= rot_verdicts(&rot, VERDICTS[i].code);
    }
    for (uint32_t code = 0; code < ROT_CODES; code++) {
        other += rot_verdicts(&rot, (rot_code_t)code);
    }
    telemetry_uint("cert_other", other);
    (void)telemetry_end();
}

/* A step of a firmware update. */
static void report_update(const upd_event_t *e)
{
    telemetry_begin("upd");
    telemetry_str("state", e->state);
    telemetry_str("why", image_code_name(e->code));
    telemetry_uint("ver", e->version);
    telemetry_uint("sec", e->security);
    telemetry_uint("cyc", e->cycles);
    telemetry_uint("total_us", e->total_us);
    telemetry_uint("up_ms", board_millis());
    (void)telemetry_end();
    fw_changed = true;
}

/* The answer to a request that the PC sent with UDS. */
static void report_answer(char from, const uint8_t *answer, size_t len)
{
    static const char HEX[] = "0123456789abcdef";
    const char node[2] = {from, '\0'};
    char text[2U * UPD_MAX_ANSWER + 1U];
    size_t n = len < UPD_MAX_ANSWER ? len : UPD_MAX_ANSWER;

    for (size_t i = 0; i < n; i++) {
        text[2U * i] = HEX[answer[i] >> 4];
        text[2U * i + 1U] = HEX[answer[i] & 15U];
    }
    text[2U * n] = '\0';
    telemetry_begin("uds");
    telemetry_str("from", node);
    telemetry_str("hex", text);
    telemetry_str("why", n == 4U && answer[0] == UPD_NEGATIVE ? image_code_name((image_code_t)answer[3]) : "OK");
    (void)telemetry_end();
}

/* The running firmware, a download under way, and the images judged so far. */
static void report_firmware(void)
{
    static const struct {
        const char *key;
        image_code_t code;
    } VERDICTS[] = {{"img_ok", IMAGE_OK},
                    {"bad_sig", IMAGE_BAD_SIGNATURE},
                    {"rollback", IMAGE_ROLLBACK},
                    {"wrong_node", IMAGE_WRONG_NODE}};
    upd_running_t running = upd_running();
    uint32_t received;
    uint32_t size;
    uint32_t other = 0;

    upd_progress(&upd, &received, &size);
    telemetry_begin("fw");
    telemetry_uint("ver", running.version);
    telemetry_uint("sec", running.security);
    telemetry_uint("least", running.least_security);
    telemetry_uint("log1", image_logged_security(port_flash_swapped() ? IMAGE_OTHER : IMAGE_RUNNING));
    telemetry_uint("log2", image_logged_security(port_flash_swapped() ? IMAGE_RUNNING : IMAGE_OTHER));
    telemetry_uint("conf", running.confirmed ? 1U : 0U);
    telemetry_uint("bank", port_flash_swapped() ? 2U : 1U);
    telemetry_uint("got", received);
    telemetry_uint("size", size);
    for (size_t i = 0; i < sizeof VERDICTS / sizeof VERDICTS[0]; i++) {
        telemetry_uint(VERDICTS[i].key, upd_verdicts(&upd, VERDICTS[i].code));
        other -= upd_verdicts(&upd, VERDICTS[i].code);
    }
    for (uint32_t code = 0; code < IMAGE_CODES; code++) {
        other += upd_verdicts(&upd, (image_code_t)code);
    }
    telemetry_uint("img_other", other);
    telemetry_uint("boot_us", boot_info.boot_us);
    telemetry_uint("nmi", port_flash_read_errors());
    (void)telemetry_end();
}

/* The new public keys, for the PC to sign. Public keys only: there is no way to read a private one. */
static void send_public_keys(void)
{
    static const char HEX[] = "0123456789abcdef";
    char text[2U * PUBLIC_PER_LINE + 1U];
    const uint8_t *data;
    uint32_t offset;
    uint32_t len;

    if (!NODE.initiator || telemetry_free() < PUBLIC_ROOM ||
        !rot_take_public(&rot, PUBLIC_PER_LINE, &offset, &data, &len)) {
        return;
    }
    for (uint32_t i = 0; i < len; i++) {
        text[2U * i] = HEX[data[i] >> 4];
        text[2U * i + 1U] = HEX[data[i] & 15U];
    }
    text[2U * len] = '\0';
    telemetry_begin("pub");
    telemetry_uint("off", offset);
    telemetry_str("hex", text);
    (void)telemetry_end();
}

static void start_load_meter(void)
{
    metrics_load_init(&load, board_core_hz() / 1000U * LOAD_WINDOW_MS);
}

/* Every 250 ms: handshake state, bus load and processor load since the last time. */
static void report_system(void)
{
    static uint32_t last_us;
    static uint32_t last_bus_time;
    can_link_stats_t can;
    uint32_t now_us = board_micros();
    uint32_t elapsed_us = now_us - last_us;
    bool has_session = hs_session(&hs) != NULL;

    can_link_get_stats(&can);
    telemetry_begin("sys");
    telemetry_str("hs", hs_running(&hs) ? "HANDSHAKE" : has_session ? "CONFIRMED" : "NO_SESSION");
    telemetry_uint("sess", hs_session_number(&hs));
    telemetry_uint("age_ms", has_session ? board_millis() - session_since_ms : 0U);
    telemetry_str("crypto", secoc_uses_software() ? "SW" : "HW");
    /* Units of 0.5 us, so 5000 * units / us is in hundredths of a percent. */
    telemetry_hundredths("load", (uint32_t)((uint64_t)(can.bus_time - last_bus_time) * 5000U /
                                            (elapsed_us > 0U ? elapsed_us : 1U)));
    telemetry_hundredths("cpu", metrics_load_take(&load));
    (void)telemetry_end();
    last_us = now_us;
    last_bus_time = can.bus_time;
}

/* --- Keys --- */

/* Loads the keys and gets ready for a handshake; node A starts it. */
static nvm_status_t start_with_stored_keys(void)
{
    nvm_status_t status;

    node_set_session(NULL);
    session_number = 0;
    hs_init(&hs, &(hs_config_t){.initiator = NODE.initiator, .tp = &tp, .cycles = board_cycles});
    status = rot_load(&rot, board_micros());
    if (status == NVM_OK) {
        (void)hs_start(&hs, board_micros());
    } else {
        hs_stop(&hs);
    }
    keys_changed = true;
    return status;
}

/* --- Commands --- */

static void run_prov(const char *args)
{
    prov_answer_t a = prov_command(NODE.name[0], args, board_millis());

    telemetry_begin("prov");
    telemetry_uint("ok", a.ok ? 1U : 0U);
    telemetry_str("state", a.state);
    telemetry_uint("received", a.received);
    telemetry_uint("va", a.versions[0]);
    telemetry_uint("vb", a.versions[1]);
    telemetry_uint("anchor", a.anchor ? 1U : 0U);
    (void)telemetry_end();
    if (a.stored) {
        (void)start_with_stored_keys();
    } else if (!a.ok && rot_check(&rot) != NVM_OK) {
        hs_forget_static(&hs); /* It came from a page that is no longer right */
    }
}

static void run_rekey(const char *args)
{
    nvm_status_t status = rot_check(&rot);

    (void)args;
    if (!NODE.initiator) {
        report_cli("REKEY", false, "NOT_INITIATOR");
    } else if (status != NVM_OK) {
        hs_forget_static(&hs); /* It came from a page that is no longer right */
        report_cli("REKEY", false, status == NVM_OLD ? nvm_status_name(status) : "NO_KEYS");
    } else if (rot_busy(&rot)) {
        report_cli("REKEY", false, "KEY_ROTATION");
    } else {
        (void)hs_start(&hs, board_micros()); /* The answer is the "hs" line */
    }
}

static void run_stats(const char *args)
{
    can_link_stats_t can;
    isotp_stats_t iso;

    (void)args;
    can_link_get_stats(&can);
    isotp_get_stats(&tp, &iso);
    telemetry_begin("diag");
    telemetry_uint("ms", board_millis());
    telemetry_uint("session", hs_session(&hs) != NULL ? 1U : 0U);
    telemetry_uint("stack", board_stack_used());
    telemetry_uint("pass_us", to_us(longest_pass));
    telemetry_uint("tp_err", iso.rx_errors);
    telemetry_uint("trng", trng_faults());
    telemetry_uint("err", can.bus_errors);
    telemetry_uint("last", can.last_error);
    telemetry_uint("tec", can.tec);
    telemetry_uint("rec", can.rec);
    telemetry_uint("boff", can.bus_off);
    telemetry_uint("full", can.tx_full);
    telemetry_uint("ovf", can.rx_overflow);
    telemetry_uint("hwlost", can.rx_hw_lost);
    telemetry_uint("drop", telemetry_dropped());
    telemetry_uint("nmi", port_flash_read_errors());
    (void)telemetry_end();
    longest_pass = 0;
}

static void run_mode(const char *args)
{
    bool ok = node_set_mode(args);

    report_cli("MODE", ok, ok ? "OK" : "UNKNOWN");
}

static void run_crypto(const char *args)
{
    bool software = strcmp(args, "SW") == 0;
    bool ok = software || strcmp(args, "HW") == 0;

    if (ok) {
        secoc_use_software(software);
    }
    report_cli("CRYPTO", ok, ok ? "OK" : "UNKNOWN");
}

static void run_reset_stats(const char *args)
{
    (void)args;
    node_reset_counters();
    rot_reset_counters(&rot);
    upd_reset_counters(&upd);
    keys_changed = true;
    fw_changed = true;
    report_cli("RESET_STATS", true, "OK");
}

/* A decimal number up to max, and nothing else. */
static bool parse_number(const char *text, uint32_t max, uint32_t *value)
{
    return parse_uint(&text, max, value) && *text == '\0';
}

static void run_rate(const char *args)
{
    uint32_t rate;
    bool ok = parse_number(args, MAX_RATE, &rate) && node_set_rate(rate);

    report_cli("RATE", ok, ok ? "OK" : "REFUSED");
}

static void run_hold(const char *args)
{
    uint32_t ms;
    bool ok = parse_number(args, MAX_CUT_MS, &ms) && node_hold(ms);

    report_cli("HOLD", ok, ok ? "OK" : "REFUSED");
}

/* CUT <ms>: off the bus for that long, as if the cable were pulled. */
static void run_cut(const char *args)
{
    uint32_t ms;

    if (!parse_number(args, MAX_CUT_MS, &ms) || ms == 0U) {
        report_cli("CUT", false, "BAD_TIME");
        return;
    }
    cut_ms = ms;
    cut_start_ms = board_millis();
    board_can_standby(true);
    report_cli("CUT", true, "START");
}

/* RESET <ms>: for the power-fail test. The watchdog hits at any point, even inside a flash write. */
static void run_reset(const char *args)
{
    uint32_t ms;
    bool ok = parse_number(args, MAX_RESET_MS, &ms) && ms > 0U;

    if (ok) {
        board_reset_in(ms);
    }
    report_cli("RESET", ok, ok ? "OK" : "BAD_TIME");
}

/* ROTATE <A|B> <version>: new static keys for that node. */
static void run_rotate(const char *args)
{
    char target = parse_word(&args, "A") ? 'A' : parse_word(&args, "B") ? 'B' : '?';
    uint32_t version;

    if (!NODE.initiator) {
        report_cli("ROTATE", false, "NOT_INITIATOR");
    } else if (!parse_number(args, UINT32_MAX, &version)) {
        report_cli("ROTATE", false, "BAD_VERSION");
    } else {
        rot_code_t code = rot_start(&rot, target, version, board_micros());

        report_cli("ROTATE", code == ROT_OK, rot_code_name(code));
    }
}

/* CERT BEGIN | DATA <offset> <hex> | COMMIT <sha256>: a key certificate from the PC. */
static void run_cert(const char *args)
{
    rot_answer_t a = {.ok = false, .state = "NOT_INITIATOR"};

    if (NODE.initiator) {
        a = rot_cert_command(&rot, args, board_micros());
    }
    telemetry_begin("cert");
    telemetry_uint("ok", a.ok ? 1U : 0U);
    telemetry_str("state", a.state);
    telemetry_uint("received", a.received);
    (void)telemetry_end();
}

/* UDS BEGIN <A|B> | DATA <offset> <hex> | SEND <sha256>: a request of a firmware update from the PC. */
static void run_uds(const char *args)
{
    upd_cli_answer_t a = upd_cli(&upd, args, board_micros());

    telemetry_begin("udsin");
    telemetry_uint("ok", a.ok ? 1U : 0U);
    telemetry_str("state", a.state);
    telemetry_uint("received", a.received);
    (void)telemetry_end();
}

#ifdef SECURECAN_BENCH
/* BRAKE <0|1>: not in the released firmware. */
static void run_brake(const char *args)
{
    uint32_t on;
    bool ok = parse_number(args, 1U, &on);

    if (ok) {
        node_bench_brake(on == 1U);
    }
    report_cli("BRAKE", ok, ok ? "OK" : "UNKNOWN");
}
#endif

static void poll_cut(void)
{
    if (cut_ms > 0U && board_millis() - cut_start_ms >= cut_ms) {
        cut_ms = 0;
        board_can_standby(false);
        report_cli("CUT", true, "END");
    }
}

static void reject_command(const char *why)
{
    report_cli("?", false, why);
}

static const cli_command_t COMMANDS[] = {
    {"PROV", run_prov}, {"REKEY", run_rekey}, {"STATS", run_stats}, {"MODE", run_mode}, {"CRYPTO", run_crypto},
    {"RESET_STATS", run_reset_stats}, {"CUT", run_cut}, {"RATE", run_rate}, {"HOLD", run_hold}, {"RESET", run_reset},
    {"ROTATE", run_rotate}, {"CERT", run_cert}, {"UDS", run_uds},
#ifdef SECURECAN_BENCH
    {"BRAKE", run_brake},
#endif
};

/* --- Firmware update --- */

static image_code_t may_restart(void)
{
    return !node_standstill() ? IMAGE_NOT_STANDSTILL : rot_busy(&rot) ? IMAGE_BUSY : IMAGE_OK;
}

static void restart(void)
{
    boot_info_leave((boot_info_t){.reset_after_ms = board_reset_left()});
    board_restart();
}

/* A new image has shown that it works: it has a session with the other node.
 * Reads the flash for about 1 ms, so not in every rekey: once after a start, and again only if something is missing. */
static void confirm_image(void)
{
    static bool done;
    upd_running_t running;

    if (done) {
        return;
    }
#ifndef SECURECAN_NO_CONFIRM
    upd_confirm(&upd);
#endif
    running = upd_running();
    done = running.confirmed && running.least_security >= running.security;
    if (!confirmed && running.confirmed) {
        confirmed = true;
        if (board_reset_left() == 0U) {
            board_watchdog_start(WATCHDOG_MS);
        }
    }
    fw_changed = true;
}

/* --- Main loop --- */

static void poll_link(void)
{
    can_frame_t frame;
    hs_report_t report;
    const uint8_t *msg;
    size_t len;

    /* A complete message is taken before the next frame is looked at. */
    while (isotp_received(&tp, &len) == NULL && can_link_receive(&frame)) {
        if (!isotp_handle_frame(&tp, &frame, board_micros())) {
            node_receive(&frame);
        }
    }
    msg = isotp_received(&tp, &len);
    if (msg != NULL && (upd_receive(&upd, msg, len, board_micros()) || rot_receive(&rot, msg, len, board_micros()))) {
        isotp_release(&tp, board_micros());
    }
    hs_poll(&hs, board_micros());
    if (hs_session_number(&hs) != session_number) {
        /* Before the next frame is looked at: it may already use the new key. */
        session_number = hs_session_number(&hs);
        session_since_ms = board_millis();
        if (session_number == 1U) {
            start_load_meter(); /* The loop does more with a session: a new quiet time is needed */
        }
        node_set_session(&hs);
        rot_session_changed(&rot, board_micros());
        upd_session_changed(&upd);
        if (session_number > 0U) {
            confirm_image();
        }
    }
    if (hs_take_report(&hs, &report)) {
        report_handshake(&report);
        rot_handshake_result(&rot, report.result, board_micros());
    }
    rot_poll(&rot, board_micros());
    upd_poll(&upd, board_micros());
    isotp_poll(&tp, board_micros());
}

int main(void)
{
    const isotp_config_t tp_config = {.send = can_link_send,
                                      .tx_idle = can_link_tx_idle,
                                      .tx_id = NODE.hs_tx_id,
                                      .rx_id = NODE.rx_ids[0]};
    uint32_t last_can_poll = 0;
    uint32_t last_report = 0;
    uint32_t last_keys = 0;
    uint32_t last_fw = KEYS_PERIOD_MS / 2U; /* Not in the same pass as the keys */
    uint32_t versions[2];
    uint32_t pass_start;
    bool crypto_ok;
    bool can_ok;
    bool cli_ok;
    bool node_ok;
    nvm_status_t keys_status = NVM_FAILED;

    board_stack_paint();
    board_init();
    boot_info = boot_info_take();
    if (boot_info.reset_after_ms > 0U) {
        board_reset_in(boot_info.reset_after_ms);
    }
    confirmed = upd_running().confirmed;
    (void)image_level_security(); /* The power may have failed between the two banks */
    telemetry_init(NODE.name);
    cli_init(COMMANDS, sizeof COMMANDS / sizeof COMMANDS[0], reject_command);
    node_ok = node_init();
    cli_ok = port_cli_start();
    crypto_ok = port_crypto_init();
    can_ok = can_link_init(CAN_LINK_NORMAL, NODE.rx_ids, NODE.rx_id_count);
    isotp_init(&tp, &tp_config);
    hs_init(&hs, &(hs_config_t){.initiator = NODE.initiator, .tp = &tp, .cycles = board_cycles});
    hs_stop(&hs);
    rot_init(&rot, &(rot_config_t){.node = NODE.name[0],
                                   .hs = &hs,
                                   .tp = &tp,
                                   .hash = port_crypto_sha256_public,
                                   .cycles = board_cycles,
                                   .event = report_rotation});
    upd_init(&upd, &(upd_config_t){.node = NODE.name[0],
                                   .hs = &hs,
                                   .tp = &tp,
                                   .hash = port_crypto_sha256_public,
                                   .cycles = board_cycles,
                                   .may_restart = may_restart,
                                   .restart = restart,
                                   .event = report_update,
                                   .answer = report_answer});
    if (crypto_ok) {
        keys_status = start_with_stored_keys();
    }
    telemetry_begin("boot");
    telemetry_uint("ms", board_millis());
    telemetry_uint("can", can_ok ? 1U : 0U);
    telemetry_uint("cli", cli_ok ? 1U : 0U);
    telemetry_uint("node", node_ok ? 1U : 0U);
    telemetry_uint("crypto", crypto_ok ? 1U : 0U);
    telemetry_str("keys", nvm_status_name(keys_status));
    rot_versions(&rot, versions);
    telemetry_uint("va", versions[0]);
    telemetry_uint("vb", versions[1]);
    telemetry_uint("sets", rot_set_count(&rot));
    telemetry_uint("nmi", port_flash_read_errors());
    telemetry_uint("trial", boot_info.trial);
    telemetry_uint("boot_us", boot_info.boot_us);
    telemetry_uint("boot_nmi", boot_info.read_errors);
    (void)telemetry_end();

    start_load_meter();
    pass_start = board_cycles();
    for (;;) {
        uint32_t now;

        if (confirmed && board_reset_left() == 0U) {
            board_watchdog_refresh();
        }
        poll_link();
        if (node_poll(&hs, &tp) && !rot_busy(&rot) && hs_idle(&hs) && hs_session(&hs) != NULL) {
            (void)hs_start(&hs, board_micros());
        }
        if (!can_link_rx_waiting()) {
            (void)hs_idle_work(&hs); /* Interrupts still queue CAN frames and run the fail-safe */
        }
        cli_poll();
        poll_cut();
        prov_poll(board_millis());
        if (board_millis() != last_can_poll) {
            last_can_poll = board_millis();
            can_link_poll();
        }
        if (board_millis() - last_report >= REPORT_PERIOD_MS) {
            last_report = board_millis();
            node_report();
            report_system();
        }
        if (keys_changed || board_millis() - last_keys >= KEYS_PERIOD_MS) {
            keys_changed = false;
            last_keys = board_millis();
            report_keys();
        }
        if (fw_changed || board_millis() - last_fw >= KEYS_PERIOD_MS) {
            fw_changed = false;
            last_fw = board_millis();
            report_firmware();
        }
        send_public_keys();
        telemetry_poll();
        now = board_cycles();
        metrics_load_pass(&load, now - pass_start);
        longest_pass = now - pass_start > longest_pass ? now - pass_start : longest_pass;
        pass_start = now;
    }
}
