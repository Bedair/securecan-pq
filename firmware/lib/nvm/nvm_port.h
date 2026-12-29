/* What nvm needs from the flash. Implemented by app/port_nvm.c, and in the host tests by RAM. */
#ifndef NVM_PORT_H
#define NVM_PORT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* The first ones are in the flash bank that the program does not run from; new sets go there. */
#define NVM_PORT_SLOTS 4U

const void *nvm_port_slot(uint32_t slot);
bool nvm_port_erase(uint32_t slot);
/* offset and len are multiples of 16, data is 4-byte aligned, the place is erased. */
bool nvm_port_write(uint32_t slot, uint32_t offset, const void *data, size_t len);

/* Reads the area. True if a part of it is damaged beyond repair, as a power loss during a write can leave it;
 * its content is then worthless. */
bool nvm_port_damaged(const void *area, size_t len);

/* The trust anchor for key certificates (anchor_t). Read only: there is no function to write it. */
const void *nvm_port_anchor(void);

#endif
