#include "fail_safe.h"

#include "board.h"
#include "mx_tim2.h"

#define BLINK_US 100000U /* Half a period */

/* Shared with the interrupt; the main loop changes them only with interrupts off. */
static volatile bool active = true;
static volatile bool tripped;
static volatile uint32_t speed;
static volatile bool brake = true;
static volatile uint32_t valid_at;   /* board_cycles() when the last valid frame arrived */
static volatile uint32_t tripped_at; /* board_cycles() after the output was set */

static uint32_t valid_us; /* The same as valid_at in board_micros(), which wraps much later */
static bool timer_ok;

/* The timer counts microseconds and restarts at 0 after period_us. */
static void set_timer(uint32_t elapsed_us, uint32_t period_us)
{
    TIM2->ARR = period_us - 1U;
    TIM2->CNT = elapsed_us;
}

static void make_safe(void)
{
    active = true;
    speed = 0;
    brake = true;
    board_led(true);
    set_timer(0, BLINK_US);
}

/* Interrupt: the timer ran out. */
void HAL_TIM_UpdateCallback(hal_tim_handle_t *htim)
{
    static bool lit;

    (void)htim;
    if (!active) {
        make_safe();
        tripped_at = board_cycles();
        tripped = true;
        lit = true;
    } else {
        lit = !lit;
        board_led(lit);
    }
}

bool fail_safe_init(void)
{
    hal_tim_handle_t *timer = mx_tim2_init();

    timer_ok = timer != NULL && HAL_TIM_Start_IT(timer) == HAL_OK;
    __disable_irq();
    make_safe();
    __enable_irq();
    return timer_ok;
}

bool fail_safe_feed(uint32_t received_at)
{
    uint32_t cycles_per_us = board_core_hz() / 1000000U;
    uint32_t now_us = board_micros();
    uint32_t age_us;

    if (!timer_ok) {
        return false; /* Without the timer there is no protection, so no output either */
    }
    __disable_irq();
    age_us = (board_cycles() - received_at) / cycles_per_us;
    if (age_us < FAIL_SAFE_US) {
        set_timer(age_us, FAIL_SAFE_US);
        /* If it ran out just now, this frame has overtaken it. */
        TIM2->SR = ~TIM_SR_UIF;
        (void)TIM2->SR; /* Wait for the write to arrive */
        NVIC_ClearPendingIRQ(TIM2_IRQn);
        valid_at = received_at;
        active = false;
    }
    __enable_irq();
    if (age_us >= FAIL_SAFE_US) {
        return false;
    }
    valid_us = now_us - age_us;
    return true;
}

void fail_safe_output(uint32_t new_speed, bool new_brake)
{
    __disable_irq();
    if (!active) {
        speed = new_speed;
        brake = new_brake;
        board_led(new_brake);
    }
    __enable_irq();
}

void fail_safe_force(void)
{
    __disable_irq();
    if (!active) {
        make_safe();
    }
    __enable_irq();
}

bool fail_safe_active(void)
{
    return active;
}

uint32_t fail_safe_speed(void)
{
    return speed;
}

bool fail_safe_brake(void)
{
    return brake;
}

bool fail_safe_take_trip(fail_safe_trip_t *trip)
{
    if (!tripped) {
        return false;
    }
    trip->tripped_us = (tripped_at - valid_at) / (board_core_hz() / 1000000U);
    trip->seen_us = fail_safe_gap_us();
    tripped = false;
    return true;
}

uint32_t fail_safe_gap_us(void)
{
    return board_micros() - valid_us;
}
