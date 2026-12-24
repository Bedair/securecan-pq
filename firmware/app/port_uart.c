/* telemetry's hardware port: USART2, wired to the ST-LINK virtual COM port, interrupt-driven. */
#include "mx_usart2.h"
#include "telemetry.h"

static volatile bool sending;

bool telemetry_port_busy(void)
{
    return sending;
}

void telemetry_port_write(const char *data, size_t len)
{
    sending = true;
    if (HAL_UART_Transmit_IT(mx_usart2_uart_gethandle(), data, (uint32_t)len) != HAL_OK) {
        sending = false;
    }
}

void HAL_UART_TxCpltCallback(hal_uart_handle_t *huart)
{
    (void)huart;
    sending = false;
}
