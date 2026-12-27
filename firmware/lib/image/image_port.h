/* What image needs from the flash. Implemented by app/port_image.c, and in the host tests by RAM.
 *
 * Banks are named by what they do now: the program runs from IMAGE_RUNNING, and only IMAGE_OTHER can take an
 * update. A swap exchanges them. */
#ifndef IMAGE_PORT_H
#define IMAGE_PORT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef enum { IMAGE_RUNNING, IMAGE_OTHER, IMAGE_BANKS } image_bank_t;

#define IMAGE_PORT_PAGE       8192U
#define IMAGE_PORT_SLOT_PAGES 25U /* The first one for manifest and marks */

/* The slot of a bank, IMAGE_PORT_SLOT_PAGES long. */
const uint8_t *image_port_slot(image_bank_t bank);
/* Page 0 to IMAGE_PORT_SLOT_PAGES - 1 of the other bank's slot. */
bool image_port_erase(uint32_t page);
/* Into the slot; offset and len are multiples of 16, data is 4-byte aligned, the place is erased. In the running
 * bank only the first page can be written. */
bool image_port_write(image_bank_t bank, uint32_t offset, const void *data, size_t len);

/* The page for the log of security versions. */
const uint8_t *image_port_log(image_bank_t bank);
bool image_port_erase_log(image_bank_t bank);
bool image_port_write_log(image_bank_t bank, uint32_t offset, const void *data, size_t len);

/* Reads the area; true if a part of it cannot be read any more. */
bool image_port_damaged(const void *area, size_t len);

/* The trust anchor for firmware (anchor_t). Read only: there is no function to write it. */
const void *image_port_anchor(void);

#endif
