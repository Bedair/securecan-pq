/* Reception from the virtual COM port, for lib/cli. */
#ifndef PORT_CLI_H
#define PORT_CLI_H

#include <stdbool.h>

/* Call after cli_init(). */
bool port_cli_start(void);

#endif
