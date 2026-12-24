#include "board.h"

#include "mx_gpio_default.h"
#include "mx_system.h"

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

uint32_t board_millis(void)
{
    return HAL_GetTick();
}

uint32_t board_cycles(void)
{
    return DWT->CYCCNT;
}
