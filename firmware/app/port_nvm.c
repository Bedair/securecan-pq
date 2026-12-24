/* nvm's hardware port: the key page is page 30 of flash bank 2, at 0x0807C000. The linker script
 * ends below it. The last page is left alone; it still holds a part of ST's factory demo.
 *
 * Uses ST's low-level driver, because CubeMX2 leaves the HAL's program and erase functions out. */
#include "mx_icache.h"
#include "nvm_port.h"
#include "stm32c5xx_ll_flash.h"

#define PAGE_ADDRESS     0x0807C000U
#define PAGE_INDEX       30U
#define ERASE_TIMEOUT_MS 100U
#define WRITE_TIMEOUT_MS 10U
#define UNIT_WORDS       4U /* The flash is written 16 bytes at a time */

_Static_assert(PAGE_ADDRESS == FLASH_BASE + FLASH_SIZE_MAX / 2U + PAGE_INDEX * FLASH_PAGE_SIZE,
               "address and page number must match");

const void *nvm_port_page(void)
{
    return (const void *)PAGE_ADDRESS;
}

static bool wait_done(uint32_t timeout_ms)
{
    uint32_t start = HAL_GetTick();
    bool ok;

    while (LL_FLASH_IsActiveFlag(FLASH, LL_FLASH_FLAG_STATUS_ALL) != 0U) {
        if (HAL_GetTick() - start > timeout_ms) {
            return false;
        }
    }
    ok = LL_FLASH_ReadFlag(FLASH, LL_FLASH_FLAG_ERRORS_ALL) == 0U;
    LL_FLASH_ClearFlag(FLASH, LL_FLASH_FLAG_ERRORS_ALL);
    LL_FLASH_ClearFlag_EOP(FLASH);
    return ok;
}

static bool unlock(void)
{
    LL_FLASH_ClearFlag(FLASH, LL_FLASH_FLAG_ERRORS_ALL);
    return HAL_FLASH_ITF_Unlock(HAL_FLASH) == HAL_OK && wait_done(WRITE_TIMEOUT_MS);
}

/* The cache may still hold what the page contained before. */
static bool finish(bool ok)
{
    LL_FLASH_Lock(FLASH);
    return HAL_ICACHE_Invalidate(mx_icache_gethandle()) == HAL_OK && ok;
}

bool nvm_port_erase(void)
{
    bool ok = unlock();

    if (ok) {
        LL_FLASH_StartErasePage(FLASH,
                                LL_FLASH_OB_IsBankSwapped(FLASH) == 0U ? LL_FLASH_ERASE_BANK_2
                                                                      : LL_FLASH_ERASE_BANK_1,
                                LL_FLASH_ERASE_USER_AREA, PAGE_INDEX);
        ok = wait_done(ERASE_TIMEOUT_MS);
        LL_FLASH_DisablePageErase(FLASH);
    }
    return finish(ok);
}

bool nvm_port_write(const void *data, size_t len)
{
    const uint32_t *from = data;
    volatile uint32_t *to = (volatile uint32_t *)PAGE_ADDRESS;
    bool ok = len <= FLASH_PAGE_SIZE && len % (4U * UNIT_WORDS) == 0U && unlock();

    if (ok) {
        LL_FLASH_EnableProgramming(FLASH);
        for (size_t left = len / 4U; ok && left > 0U; left -= UNIT_WORDS) {
            __disable_irq(); /* The four words must follow each other */
            for (uint32_t i = 0; i < UNIT_WORDS; i++) {
                *to++ = *from++;
            }
            __enable_irq();
            ok = wait_done(WRITE_TIMEOUT_MS);
        }
        LL_FLASH_DisableProgramming(FLASH);
    }
    return finish(ok);
}
