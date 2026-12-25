/* SecureCAN PQ - entry point, shared by both nodes. The build links node_a.c or node_b.c.
 *
 * Common to both: handshake, provisioning, commands, telemetry. What a node does with its session is
 * in node_a.c and node_b.c. */
#include <stddef.h>
#include <string.h>

#include "board.h"
#include "can_link.h"
#include "cli.h"
#include "handshake.h"
#include "isotp.h"
#include "metrics.h"
#include "node.h"
#include "nvm.h"
#include "port_cli.h"
#include "port_crypto.h"
#include "prov.h"
#include "secoc.h"
#include "telemetry.h"
#include "trng.h"

#define REPORT_PERIOD_MS 250U
#define MAX_CUT_MS       120000U
#define MAX_RATE         10000U
#define LOAD_WINDOW_MS   5U /* Fits between two frames at 50 per second */

static isotp_t tp;
static hs_t hs;
static uint32_t session_number; /* The one the node works with */
static uint32_t session_since_ms;
static metrics_load_t load;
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
    const nvm_keys_t *keys;
    nvm_status_t status = nvm_load(NODE.name[0], &keys);

    node_set_session(NULL);
    session_number = 0;
    if (status == NVM_OK) {
        const hs_config_t config = {.initiator = NODE.initiator,
                                    .own_dk = keys->own_dk,
                                    .peer_ek = keys->peer_ek,
                                    .tp = &tp,
                                    .cycles = board_cycles};
        hs_init(&hs, &config);
        (void)hs_start(&hs, board_micros());
    } else {
        hs_stop(&hs);
    }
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
    (void)telemetry_end();
    if (a.stored) {
        (void)start_with_stored_keys();
    }
}

static void run_rekey(const char *args)
{
    const nvm_keys_t *keys;

    (void)args;
    if (!NODE.initiator) {
        report_cli("REKEY", false, "NOT_INITIATOR");
    } else if (nvm_load(NODE.name[0], &keys) != NVM_OK) {
        report_cli("REKEY", false, "NO_KEYS");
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
    (void)telemetry_end();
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
    report_cli("RESET_STATS", true, "OK");
}

/* A decimal number up to max, and nothing else. */
static bool parse_number(const char *text, uint32_t max, uint32_t *value)
{
    if (*text == '\0') {
        return false;
    }
    *value = 0;
    for (; *text != '\0'; text++) {
        if (*text < '0' || *text > '9') {
            return false;
        }
        *value = *value * 10U + (uint32_t)(*text - '0');
        if (*value > max) {
            return false;
        }
    }
    return true;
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
    {"RESET_STATS", run_reset_stats}, {"CUT", run_cut}, {"RATE", run_rate}, {"HOLD", run_hold}};

/* --- Main loop --- */

static void poll_link(void)
{
    can_frame_t frame;
    hs_report_t report;
    size_t len;

    /* A complete message is taken before the next frame is looked at. */
    while (isotp_received(&tp, &len) == NULL && can_link_receive(&frame)) {
        if (!isotp_handle_frame(&tp, &frame, board_micros())) {
            node_receive(&frame);
        }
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
    }
    isotp_poll(&tp, board_micros());
    if (hs_take_report(&hs, &report)) {
        report_handshake(&report);
    }
}

int main(void)
{
    const isotp_config_t tp_config = {.send = can_link_send,
                                      .tx_idle = can_link_tx_idle,
                                      .tx_id = NODE.hs_tx_id,
                                      .rx_id = NODE.rx_ids[0]};
    uint32_t last_can_poll = 0;
    uint32_t last_report = 0;
    uint32_t pass_start;
    bool crypto_ok;
    bool can_ok;
    bool cli_ok;
    bool node_ok;
    nvm_status_t keys_status = NVM_FAILED;

    board_stack_paint();
    board_init();
    telemetry_init(NODE.name);
    cli_init(COMMANDS, sizeof COMMANDS / sizeof COMMANDS[0], reject_command);
    node_ok = node_init();
    cli_ok = port_cli_start();
    crypto_ok = port_crypto_init();
    can_ok = can_link_init(CAN_LINK_NORMAL, NODE.rx_ids, NODE.rx_id_count);
    isotp_init(&tp, &tp_config);
    hs_init(&hs, &(hs_config_t){.initiator = NODE.initiator, .tp = &tp, .cycles = board_cycles});
    hs_stop(&hs);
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
    (void)telemetry_end();

    start_load_meter();
    pass_start = board_cycles();
    for (;;) {
        uint32_t now;

        poll_link();
        if (node_poll(&hs, &tp) && hs_idle(&hs) && hs_session(&hs) != NULL) {
            (void)hs_start(&hs, board_micros());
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
        telemetry_poll();
        now = board_cycles();
        metrics_load_pass(&load, now - pass_start);
        pass_start = now;
    }
}
