/* image's hardware port, for the bootloader and the main program. */
#include "image_port.h"
#include "port_flash.h"

#define SLOT_BYTES (IMAGE_PORT_SLOT_PAGES * PORT_FLASH_PAGE_BYTES)

_Static_assert(IMAGE_PORT_PAGE == PORT_FLASH_PAGE_BYTES &&
                   PORT_FLASH_SLOT_PAGE + IMAGE_PORT_SLOT_PAGES == PORT_FLASH_LOG_PAGE,
               "the slot fills the pages between bootloader and log");
_Static_assert(IMAGE_OTHER == PORT_FLASH_OTHER, "the same numbers");

const uint8_t *image_port_slot(image_bank_t bank)
{
    return (const uint8_t *)port_flash_address(bank, PORT_FLASH_SLOT_PAGE);
}

bool image_port_erase(uint32_t page)
{
    return page < IMAGE_PORT_SLOT_PAGES && port_flash_erase(PORT_FLASH_OTHER, PORT_FLASH_SLOT_PAGE + page);
}

bool image_port_write(image_bank_t bank, uint32_t offset, const void *data, size_t len)
{
    uint32_t end = bank == IMAGE_OTHER ? SLOT_BYTES : PORT_FLASH_PAGE_BYTES;

    return offset <= end && len <= end - offset &&
           port_flash_write(port_flash_address(bank, PORT_FLASH_SLOT_PAGE) + offset, data, len);
}

const uint8_t *image_port_log(image_bank_t bank)
{
    return (const uint8_t *)port_flash_address(bank, PORT_FLASH_LOG_PAGE);
}

bool image_port_erase_log(image_bank_t bank)
{
    return port_flash_erase(bank, PORT_FLASH_LOG_PAGE);
}

bool image_port_write_log(image_bank_t bank, uint32_t offset, const void *data, size_t len)
{
    return offset <= PORT_FLASH_PAGE_BYTES && len <= PORT_FLASH_PAGE_BYTES - offset &&
           port_flash_write(port_flash_address(bank, PORT_FLASH_LOG_PAGE) + offset, data, len);
}

bool image_port_damaged(const void *area, size_t len)
{
    return port_flash_damaged(area, len);
}

const void *image_port_anchor(void)
{
    return (const void *)(PORT_FLASH_BASE + PORT_FLASH_ANCHOR_AT);
}
