/* The flash as the bootloader and the main program share it: two banks of 32 pages. The bank that the program
 * runs from always starts at 0x08000000, the other one at 0x08040000; a swap exchanges them.
 *
 *   page 0 to 1    bootloader, with the trust anchor for firmware in its last 128 bytes
 *   page 2         manifest, signature and marks of the image
 *   page 3 to 26   image
 *   page 27        log of security versions
 *   page 28        trust anchor for key certificates
 *   page 29, 30    key slots
 *   page 31        not used
 *
 * Bootloader and trust anchors are written through the ST-LINK alone: the functions here refuse their pages. */
#ifndef PORT_FLASH_H
#define PORT_FLASH_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define PORT_FLASH_BASE       0x08000000U
#define PORT_FLASH_BANK_BYTES 0x40000U
#define PORT_FLASH_PAGE_BYTES 0x2000U

#define PORT_FLASH_ANCHOR_AT  0x3F80U /* In the bank: trust anchor for firmware */
#define PORT_FLASH_SLOT_PAGE  2U
#define PORT_FLASH_LOG_PAGE   27U
#define PORT_FLASH_CERT_PAGE  28U
#define PORT_FLASH_KEYS_PAGE  29U
#define PORT_FLASH_LAST_PAGE  30U

#define PORT_FLASH_OTHER 1U /* Bank numbers: 0 = the program runs from it */

uint32_t port_flash_address(uint32_t bank, uint32_t page);
bool port_flash_erase(uint32_t bank, uint32_t page);
/* offset and len are multiples of 16, data is 4-byte aligned, the place is erased and within one bank. */
bool port_flash_write(uint32_t address, const void *data, size_t len);

/* Reads the area. True if a part of it is damaged beyond repair. */
bool port_flash_damaged(const void *area, size_t len);
/* How often a read error (NMI) was handled since the start. Several for one damaged place. */
uint32_t port_flash_read_errors(void);

bool port_flash_swapped(void);
/* Exchanges the banks. It counts from the next reset on; a reset during the call leaves them as they were. */
bool port_flash_swap(void);

#endif
