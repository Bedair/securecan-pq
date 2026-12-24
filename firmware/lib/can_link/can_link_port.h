/* What can_link needs from the hardware. Implemented by app/port_can.c on the target and by a fake
 * in the host tests. */
#ifndef CAN_LINK_PORT_H
#define CAN_LINK_PORT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint8_t new_errors; /* Protocol errors since the previous read (the hardware stops at 255) */
    uint8_t tec;
    uint8_t rec;
    uint8_t arb_error;  /* Latest error code outside the data phase: 1-6; 0 or 7 = nothing new */
    uint8_t data_error; /* The same for the data phase */
    uint8_t tdc;
    bool bus_off;
} can_port_status_t;

bool can_port_start(bool loopback, const uint32_t *rx_ids, size_t rx_id_count);
bool can_port_send(uint32_t id, uint8_t dlc, const uint8_t *data); /* False if the FIFO is full */
bool can_port_tx_idle(void); /* No frame waiting or being sent */
void can_port_read_status(can_port_status_t *status);
void can_port_recover(void); /* Leaves bus-off once the bus has been idle long enough */

#endif
