/* SecureCAN PQ - bootloader. The same program is in both banks and runs after every reset, from the bank that is
 * mapped to 0x08000000. It checks the images (lib/boot) and starts the newest valid one, after a swap of the banks
 * if it is in the other one. It has no way to receive anything: it is written through the ST-LINK alone.
 *
 * LD1 blinks fast, which on node B means fail-safe: no image is running that could drive anything. */
#include "board.h"
#include "boot.h"
#include "boot_info.h"
#include "mx_gpio_default.h"
#include "mx_hash.h"
#include "mx_icache.h"
#include "mx_rcc.h"
#include "mx_system.h"
#include "port_crypto.h"
#include "port_flash.h"
#include "stm32c5xx_ll_rcc.h"

#ifdef NODE_ROLE_A
#define NODE_NAME 'A'
#else
#define NODE_NAME 'B'
#endif

#define BLINK_MS       50U
#define WATCHDOG_MS    2000U  /* For the bootloader, and for a confirmed image */
#define TRIAL_MS       40000U /* For an image to confirm itself */
#define MAX_SWAPS      2U     /* In a row: more than that means that swapping does not work */
#define APP_ADDRESS    (PORT_FLASH_BASE + PORT_FLASH_SLOT_PAGE * PORT_FLASH_PAGE_BYTES + IMAGE_AT)

static boot_info_t info;
static uint32_t init_us;     /* Until the clock runs at full speed */
static uint32_t init_cycles; /* Counter at that moment */

static void idle(void)
{
    board_blink(BLINK_MS);
    if (info.reset_after_ms == 0U) {
        board_watchdog_refresh();
    }
}

static bool start_up(void)
{
    uint32_t slow_hz = SystemCoreClock;
    bool ok;

    DCB->DEMCR |= DCB_DEMCR_TRCENA_Msk;
    DWT->CYCCNT = 0U;
    DWT->CTRL |= DWT_CTRL_CYCCNTENA_Msk;
    ok = HAL_Init() == HAL_OK && mx_icache_init() != NULL &&
         HAL_ICACHE_Start(mx_icache_gethandle(), HAL_ICACHE_IT_NONE) == HAL_OK && mx_rcc_init() == SYSTEM_OK &&
         mx_rcc_peripherals_clock_config() == SYSTEM_OK;
    init_cycles = DWT->CYCCNT;
    init_us = init_cycles / (slow_hz / 1000000U); /* The clock is raised in the last few of them */
    return ok && mx_gpio_default_init() == SYSTEM_OK && mx_hash_init() != NULL;
}

static uint32_t elapsed_us(void)
{
    return init_us + (DWT->CYCCNT - init_cycles) / (SystemCoreClock / 1000000U);
}

/* What is left of the RESET command's time. */
static uint32_t reset_time_left(void)
{
    uint32_t ms = elapsed_us() / 1000U;

    return info.reset_after_ms == 0U ? 0U : info.reset_after_ms > ms + 1U ? info.reset_after_ms - ms : 1U;
}

static void leave_info(bool trial, uint32_t swaps)
{
    boot_info_leave((boot_info_t){.boot_us = info.boot_us + elapsed_us(),
                                  .swaps = swaps,
                                  .trial = trial ? 1U : 0U,
                                  .read_errors = info.read_errors + port_flash_read_errors(),
                                  .reset_after_ms = reset_time_left()});
}

/* Puts back what the start-up changed, then does what the hardware does after a reset. */
static _Noreturn void start_image(void)
{
    const uint32_t *vectors = (const uint32_t *)APP_ADDRESS;
    uint32_t stack = vectors[0];
    uint32_t entry = vectors[1];

    mx_hash_deinit();
    mx_icache_deinit();
    HAL_RCC_Reset(); /* Counts on the timer interrupt */
    __disable_irq();
    SysTick->CTRL = 0U;
    for (uint32_t i = 0; i < sizeof NVIC->ICER / sizeof NVIC->ICER[0]; i++) {
        NVIC->ICER[i] = 0xFFFFFFFFU;
        NVIC->ICPR[i] = 0xFFFFFFFFU;
    }
    SCB->ICSR = SCB_ICSR_PENDSTCLR_Msk;
    SCB->VTOR = APP_ADDRESS;
    __DSB();
    __ISB();
    __asm volatile("msr psplim, %2\n"
                   "msr msplim, %2\n"
                   "msr msp, %0\n"
                   "cpsie i\n"
                   "bx %1\n"
                   :
                   : "r"(stack), "r"(entry), "r"(0U));
    __builtin_unreachable();
}

int main(void)
{
    boot_choice_t choice = {.action = BOOT_NOTHING};
    bool restarted = LL_RCC_IsActiveFlag_SFTRST() != 0U && LL_RCC_IsActiveFlag_IWDGRST() == 0U;
    bool ok;

    info = boot_info_take();
    LL_RCC_ForceClearResetFlags();
    LL_RCC_ReleaseClearResetFlags();
    if (!restarted) {
        info = (boot_info_t){0}; /* Of an earlier start */
    }
    ok = start_up();
    board_watchdog_start(info.reset_after_ms != 0U ? info.reset_after_ms : WATCHDOG_MS);
    if (ok) {
        choice = boot_choose(NODE_NAME, info.swaps < MAX_SWAPS, port_crypto_sha256_public, idle);
    }
    if (choice.action == BOOT_SWAP) {
        leave_info(false, info.swaps + 1U);
        (void)port_flash_swap(); /* If it fails, the next start tries again, up to MAX_SWAPS */
        NVIC_SystemReset();
    }
    if (choice.action == BOOT_START) {
        if (info.reset_after_ms == 0U) {
            board_watchdog_start(choice.trial ? TRIAL_MS : WATCHDOG_MS);
        }
        leave_info(choice.trial, 0U);
        start_image();
    }
    for (;;) {
        idle();
    }
}
