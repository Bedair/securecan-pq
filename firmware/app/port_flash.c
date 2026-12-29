/* Uses ST's low-level driver, because CubeMX2 leaves the HAL's program and erase functions out. */
#include "port_flash.h"

#include "mx_icache.h"
#include "stm32c5xx_ll_flash.h"

#define ERASE_TIMEOUT_MS 100U
#define WRITE_TIMEOUT_MS 10U
#define SWAP_TIMEOUT_MS  500U
#define UNIT_WORDS       4U /* The flash is written 16 bytes at a time */

_Static_assert(PORT_FLASH_BASE == FLASH_BASE && PORT_FLASH_BANK_BYTES == FLASH_SIZE_MAX / 2U &&
                   PORT_FLASH_PAGE_BYTES == FLASH_PAGE_SIZE,
               "as in the device header");

static volatile bool read_error;
static volatile uint32_t read_errors;

uint32_t port_flash_address(uint32_t bank, uint32_t page)
{
    return PORT_FLASH_BASE + bank * PORT_FLASH_BANK_BYTES + page * PORT_FLASH_PAGE_BYTES;
}

bool port_flash_damaged(const void *area, size_t len)
{
    const volatile uint32_t *words = area;

    read_error = false;
    for (size_t i = 0; i < len / 4U; i++) {
        (void)words[i];
    }
    __DSB();
    return read_error;
}

/* A reset during a write or erase can leave 16 bytes that not even the error correction can read. Reading
 * them raises an NMI, for which ST's start-up code has only an endless loop. */
void NMI_Handler(void)
{
    if (LL_FLASH_IsActiveFlag_ECCD(FLASH) == 0U) {
        for (;;) { /* Nothing else is expected to raise one */
        }
    }
    LL_FLASH_ClearFlag_ECCD(FLASH);
    read_error = true;
    read_errors++;
}

uint32_t port_flash_read_errors(void)
{
    return read_errors;
}

static bool allowed(uint32_t page)
{
    return page >= PORT_FLASH_SLOT_PAGE && page <= PORT_FLASH_LAST_PAGE && page != PORT_FLASH_CERT_PAGE;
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

bool port_flash_erase(uint32_t bank, uint32_t page)
{
    /* The controller counts the banks as they are built in. */
    bool second = (bank == PORT_FLASH_OTHER) != port_flash_swapped();
    bool ok = allowed(page) && unlock();

    if (ok) {
        LL_FLASH_StartErasePage(FLASH, second ? LL_FLASH_ERASE_BANK_2 : LL_FLASH_ERASE_BANK_1,
                                LL_FLASH_ERASE_USER_AREA, page);
        ok = wait_done(ERASE_TIMEOUT_MS);
        LL_FLASH_DisablePageErase(FLASH);
    }
    return finish(ok);
}

bool port_flash_write(uint32_t address, const void *data, size_t len)
{
    const uint32_t *from = data;
    volatile uint32_t *to = (volatile uint32_t *)address;
    uint32_t start = (address - PORT_FLASH_BASE) % PORT_FLASH_BANK_BYTES;
    uint32_t first = start / PORT_FLASH_PAGE_BYTES;
    uint32_t last = (uint32_t)(start + len - 1U) / PORT_FLASH_PAGE_BYTES;
    bool ok = address >= PORT_FLASH_BASE && address - PORT_FLASH_BASE < 2U * PORT_FLASH_BANK_BYTES && len > 0U &&
              len <= PORT_FLASH_BANK_BYTES && (address | len) % (4U * UNIT_WORDS) == 0U;

    for (uint32_t page = first; ok && page <= last; page++) {
        ok = allowed(page);
    }
    ok = ok && unlock();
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

bool port_flash_swapped(void)
{
    return LL_FLASH_OB_IsBankSwapped(FLASH) != 0U;
}

/* RM0522, "Bank swapping": wait, clear errors, unlock, set SWAP_BANK, start, wait. */
bool port_flash_swap(void)
{
    uint32_t wanted = port_flash_swapped() ? LL_FLASH_OB_BANK_NOT_SWAPPED : LL_FLASH_OB_BANK_SWAPPED;
    bool ok = wait_done(WRITE_TIMEOUT_MS) && unlock() && HAL_FLASH_ITF_OB_Unlock(HAL_FLASH) == HAL_OK;

    if (ok) {
        LL_FLASH_OB_SetSwapBank(FLASH, wanted);
        LL_FLASH_OB_StartModification(FLASH);
        ok = wait_done(SWAP_TIMEOUT_MS);
    }
    LL_FLASH_OB_Lock(FLASH);
    LL_FLASH_Lock(FLASH);
    return ok;
}
