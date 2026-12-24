/* SecureCAN PQ - entry point, shared by both nodes. The build links node_a.c or node_b.c.
 *
 * Phase 5: handshake at power-up and on REKEY, provisioning. Without a confirmed session the node
 * is in fail-safe; no application frame exists yet. */
#include <stddef.h>

#include "board.h"
#include "can_link.h"
#include "cli.h"
#include "handshake.h"
#include "isotp.h"
#include "node.h"
#include "nvm.h"
#include "port_cli.h"
#include "port_crypto.h"
#include "prov.h"
#include "telemetry.h"
#include "trng.h"

static isotp_t tp;
static hs_t hs;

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

/* --- Keys --- */

/* Loads the keys and gets ready for a handshake; node A starts it. */
static nvm_status_t start_with_stored_keys(void)
{
    const nvm_keys_t *keys;
    nvm_status_t status = nvm_load(NODE.name[0], &keys);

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
    telemetry_begin("stat");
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

static void reject_command(const char *why)
{
    report_cli("?", false, why);
}

static const cli_command_t COMMANDS[] = {
    {"PROV", run_prov}, {"REKEY", run_rekey}, {"STATS", run_stats}};

/* --- Main loop --- */

static void poll_link(void)
{
    can_frame_t frame;
    hs_report_t report;
    size_t len;

    /* A complete message is taken before the next frame is looked at. */
    while (isotp_received(&tp, &len) == NULL && can_link_receive(&frame)) {
        (void)isotp_handle_frame(&tp, &frame, board_micros());
    }
    hs_poll(&hs, board_micros());
    isotp_poll(&tp, board_micros());
    if (hs_take_report(&hs, &report)) {
        report_handshake(&report);
    }
}

int main(void)
{
    const uint32_t rx_ids[] = {NODE.hs_rx_id};
    const isotp_config_t tp_config = {.send = can_link_send,
                                      .tx_idle = can_link_tx_idle,
                                      .tx_id = NODE.hs_tx_id,
                                      .rx_id = NODE.hs_rx_id};
    uint32_t last_can_poll = 0;
    bool crypto_ok;
    bool can_ok;
    bool cli_ok;
    nvm_status_t keys_status = NVM_FAILED;

    board_stack_paint();
    board_init();
    telemetry_init(NODE.name);
    cli_init(COMMANDS, sizeof COMMANDS / sizeof COMMANDS[0], reject_command);
    cli_ok = port_cli_start();
    crypto_ok = port_crypto_init();
    can_ok = can_link_init(CAN_LINK_NORMAL, rx_ids, 1U);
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
    telemetry_uint("crypto", crypto_ok ? 1U : 0U);
    telemetry_str("keys", nvm_status_name(keys_status));
    (void)telemetry_end();

    for (;;) {
        poll_link();
        cli_poll();
        prov_poll(board_millis());
        if (board_millis() != last_can_poll) {
            last_can_poll = board_millis();
            can_link_poll();
        }
        telemetry_poll();
        board_blink(hs_session(&hs) != NULL ? 500U : 100U); /* Fast: no session, fail-safe */
    }
}
