#include "board.h"

#include "metrics.h"
#include "mx_gpio_default.h"
#include "mx_system.h"
#include "stm32c5xx_ll_iwdg.h"

void board_init(void)
{
    if (mx_system_init() != SYSTEM_OK) {
        /* Clock or peripheral setup failed: stay here with the LED off. */
        for (;;) {
        }
    }
    DCB->DEMCR |= DCB_DEMCR_TRCENA_Msk;
    DWT->CYCCNT = 0U;
    DWT->CTRL |= DWT_CTRL_CYCCNTENA_Msk;
}

void board_blink(uint32_t half_period_ms)
{
    static uint32_t last;

    if (board_millis() - last >= half_period_ms) {
        last = board_millis();
        HAL_GPIO_TogglePin(PA5_PORT, PA5_PIN);
    }
}

void board_led(bool on)
{
    HAL_GPIO_WritePin(PA5_PORT, PA5_PIN, on ? PA5_ACTIVE_STATE : PA5_INACTIVE_STATE);
}

bool board_button_held(void)
{
    static bool held;
    static uint32_t changed_ms;
    bool now = HAL_GPIO_ReadPin(PC13_PORT, PC13_PIN) == HAL_GPIO_PIN_SET;

    /* The first edge counts at once; then the contacts get 30 ms to settle. */
    if (now != held && board_millis() - changed_ms >= 30U) {
        held = now;
        changed_ms = board_millis();
    }
    return held;
}

bool board_button_pressed(void)
{
    static bool was_held;
    bool held = board_button_held();
    bool pressed = held && !was_held;

    was_held = held;
    return pressed;
}

void board_can_standby(bool standby)
{
    HAL_GPIO_WritePin(PE2_PORT, PE2_PIN, standby ? HAL_GPIO_PIN_SET : HAL_GPIO_PIN_RESET);
}

void board_watchdog_start(uint32_t ms)
{
    bool fine = ms <= IWDG_RLR_RL;

    /* It counts at 32 kHz / 32, about once per ms, or at 32 kHz / 1024, once in 32 ms. */
    LL_IWDG_Enable(IWDG);
    LL_IWDG_EnableWriteAccess(IWDG);
    LL_IWDG_SetPrescaler(IWDG, fine ? LL_IWDG_PRESCALER_32 : LL_IWDG_PRESCALER_1024);
    LL_IWDG_SetReloadCounter(IWDG, fine ? ms : ms / 32U);
    while (LL_IWDG_IsReady(IWDG) == 0U) {
    }
    LL_IWDG_ReloadCounter(IWDG);
}

void board_watchdog_refresh(void)
{
    LL_IWDG_ReloadCounter(IWDG);
}

static uint32_t reset_in_ms; /* 0: no reset asked for */
static uint32_t reset_since_ms;

void board_reset_in(uint32_t ms)
{
    reset_in_ms = ms;
    reset_since_ms = board_millis();
    board_watchdog_start(ms);
}

uint32_t board_reset_left(void)
{
    uint32_t passed = board_millis() - reset_since_ms;

    return reset_in_ms == 0U ? 0U : reset_in_ms > passed + 1U ? reset_in_ms - passed : 1U;
}

void board_restart(void)
{
    NVIC_SystemReset();
}

uint32_t board_millis(void)
{
    return HAL_GetTick();
}

uint32_t board_cycles(void)
{
    return DWT->CYCCNT;
}

uint32_t board_micros(void)
{
    static uint32_t last;
    static uint32_t rest; /* Cycles not yet counted as a whole microsecond */
    static uint32_t micros;
    uint32_t cycles_per_us = SystemCoreClock / 1000000U;
    uint32_t cycles = board_cycles();
    uint32_t elapsed = cycles - last;

    last = cycles;
    micros += elapsed / cycles_per_us;
    rest += elapsed % cycles_per_us;
    if (rest >= cycles_per_us) {
        rest -= cycles_per_us;
        micros++;
    }
    return micros;
}

uint32_t board_core_hz(void)
{
    return SystemCoreClock;
}

/* From the linker script */
extern uint32_t __StackLimit[]; /* Lowest stack address */
extern uint32_t __StackTop[];

__attribute__((noinline)) void board_stack_paint(void)
{
    uint32_t *high = (uint32_t *)(__get_MSP() - 64U); /* Leaves room for the call that paints */

    __disable_irq(); /* An interrupt would use the stack that is being painted */
    metrics_stack_paint(__StackLimit, high);
    __enable_irq();
}

uint32_t board_stack_used(void)
{
    return (uint32_t)__StackTop - (uint32_t)metrics_stack_lowest(__StackLimit, __StackTop);
}

__attribute__((noinline)) uint32_t board_stack_peak(void (*fn)(void))
{
    uint32_t sp = __get_MSP();
    uint32_t *high = (uint32_t *)(sp - 64U); /* Leaves room for the call that paints */

    __disable_irq(); /* An interrupt would use the stack that is being painted */
    metrics_stack_paint(__StackLimit, high);
    __enable_irq();
    fn();
    return sp - (uint32_t)metrics_stack_lowest(__StackLimit, high);
}
