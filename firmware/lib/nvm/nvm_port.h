/* What nvm needs from the flash. Implemented by app/port_nvm.c, and in the host tests by RAM. */
#ifndef NVM_PORT_H
#define NVM_PORT_H

#include <stdbool.h>
#include <stddef.h>

const void *nvm_port_page(void);
bool nvm_port_erase(void);
/* Writes the start of the erased page. len is a multiple of 16, data is 4-byte aligned. */
bool nvm_port_write(const void *data, size_t len);

#endif
