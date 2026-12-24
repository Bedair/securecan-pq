/* Node A: sensor and attacker. Sends a signed SPEED_CMD every 20 ms while it has a session. The user
 * button is the brake pedal. The MODE command selects the attack that runs alongside.
 *
 * LD1: blinks slowly in NORMAL, faster during an attack, very fast without a session. */
#include <string.h>

#include "attack.h"
#include "board.h"
#include "node.h"
#include "secoc.h"
#include "telemetry.h"

const node_t NODE = {.name = "A",
                     .initiator = true,
                     .hs_tx_id = 0x700U,
                     .rx_ids = {0x701U},
                     .rx_id_count = 1U};

static const cmac_hw_t *session; /* NULL: none */
static freshness_tx_t counter;
static uint32_t last_send_ms;
static uint32_t frames_sent;
static uint16_t speed;
static bool brake;

/* Stands in for the potentiometer: from 100 to 900 and back in 8 s. It never reaches 1000, so
 * only an attack does. */
static uint16_t read_speed(void)
{
    uint32_t t = board_millis() % 8000U;

    return (uint16_t)(100U + (t < 4000U ? t : 8000U - t) / 5U);
}

static void send_speed(void)
{
    can_frame_t frame = {.id = SECOC_SPEED_CMD.can_id, .len = SECOC_FRAME_BYTES};
    uint8_t payload[SECOC_PAYLOAD_BYTES] = {0};
    uint32_t value;

    speed = read_speed();
    payload[0] = (uint8_t)speed;
    payload[1] = (uint8_t)(speed >> 8);
    payload[2] = brake ? SPEED_FLAG_BRAKE : 0U;
    /* A counter is used up only if the controller takes the frame. So the counter stands still while
     * the bus is down, and node B's window still fits afterwards. */
    if (freshness_tx_peek(&counter, &value) &&
        secoc_sign(session, SECOC_SPEED_CMD, payload, value, frame.data) && can_link_send(&frame)) {
        freshness_tx_used(&counter);
        frames_sent++;
        attack_record_frame(frame.data);
    }
}

static void report_mode(void)
{
    telemetry_begin("mode");
    telemetry_str("mode", attack_name(attack_mode()));
    (void)telemetry_end();
}

void node_set_session(const hs_t *hs)
{
    session = hs != NULL ? hs_session(hs) : NULL;
    if (session != NULL) {
        freshness_tx_init(&counter, FRESHNESS_REKEY_AT, FRESHNESS_LIMIT);
        attack_new_session(hs);
    }
}

void node_receive(const can_frame_t *frame)
{
    (void)frame; /* Node A receives handshake frames only */
}

bool node_poll(const hs_t *hs, isotp_t *tp)
{
    bool rekey = false;

    brake = board_button_held();
    if (session != NULL) {
        uint32_t now_ms = board_millis();
        uint32_t value;

        if (now_ms - last_send_ms >= SPEED_CMD_PERIOD_MS) {
            /* Keeps the pace, but does not catch up after a long step of the handshake. */
            last_send_ms = now_ms - last_send_ms < 2U * SPEED_CMD_PERIOD_MS
                               ? last_send_ms + SPEED_CMD_PERIOD_MS
                               : now_ms;
            send_speed();
            (void)freshness_tx_peek(&counter, &value);
            rekey = attack_poll(hs, tp, value);
        }
        rekey = rekey || freshness_tx_needs_rekey(&counter);
    }
    board_blink(session == NULL ? 50U : attack_mode() == ATTACK_NONE ? 500U : 200U);
    return rekey;
}

bool node_set_mode(const char *name)
{
    for (uint32_t i = 0; i < ATTACK_COUNT; i++) {
        if (strcmp(name, attack_name((attack_mode_t)i)) == 0) {
            bool ok = attack_set_mode((attack_mode_t)i);

            report_mode();
            return ok;
        }
    }
    return false;
}

void node_report(void)
{
    telemetry_begin("stat");
    telemetry_str("mode", attack_name(attack_mode()));
    telemetry_uint("sess", session != NULL ? 1U : 0U);
    telemetry_uint("sent", frames_sent);
    telemetry_uint("atk", attack_frames_sent());
    telemetry_uint("atk_hs", attack_handshakes_sent());
    telemetry_uint("spd", speed);
    telemetry_uint("brk", brake ? 1U : 0U);
    (void)telemetry_end();
}
