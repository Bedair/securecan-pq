/* nvm's hardware port: two key slots in each bank. New sets always go into the bank that the program does not run
 * from (slots 0 and 1), so that writing them does not hold it up. Slots 2 and 3 are used after a firmware update:
 * the current set is then in the running bank until the next key rotation. */
#include "nvm_port.h"
#include "port_flash.h"

/* Where Phase 9's firmware, without a bootloader, had its slots 0 and 1: its keys stay valid. */
_Static_assert(PORT_FLASH_LAST_PAGE == PORT_FLASH_KEYS_PAGE + 1U, "two key pages");

static uint32_t bank_of(uint32_t slot)
{
    return slot < 2U ? PORT_FLASH_OTHER : 0U;
}

static uint32_t page_of(uint32_t slot)
{
    return PORT_FLASH_LAST_PAGE - slot % 2U;
}

const void *nvm_port_slot(uint32_t slot)
{
    return (const void *)port_flash_address(bank_of(slot), page_of(slot));
}

const void *nvm_port_anchor(void)
{
    return (const void *)port_flash_address(0U, PORT_FLASH_CERT_PAGE);
}

bool nvm_port_damaged(const void *area, size_t len)
{
    return port_flash_damaged(area, len);
}

bool nvm_port_erase(uint32_t slot)
{
    return port_flash_erase(bank_of(slot), page_of(slot));
}

bool nvm_port_write(uint32_t slot, uint32_t offset, const void *data, size_t len)
{
    return offset <= PORT_FLASH_PAGE_BYTES && len <= PORT_FLASH_PAGE_BYTES - offset &&
           port_flash_write(port_flash_address(bank_of(slot), page_of(slot)) + offset, data, len);
}
