#include "port_cli.h"

#include "cli.h"
#include "mx_usart2.h"

static uint8_t received;

static bool receive_next(hal_uart_handle_t *uart)
{
    return HAL_UART_Receive_IT(uart, &received, 1U) == HAL_OK;
}

bool port_cli_start(void)
{
    hal_uart_handle_t *uart = mx_usart2_uart_gethandle();

    /* The FIFO bridges the time in which other interrupts run: a byte takes only 11 us. */
    return HAL_UART_EnableFifoMode(uart) == HAL_OK && receive_next(uart);
}

void HAL_UART_RxCpltCallback(hal_uart_handle_t *huart, uint32_t size_byte,
                             hal_uart_rx_event_types_t rx_event)
{
    (void)size_byte;
    (void)rx_event;
    cli_isr_received(received);
    (void)receive_next(huart);
}

/* Noise or an overrun stops the reception. The damaged line is refused as a command or, for PROV,
 * by the hash. */
void HAL_UART_ErrorCallback(hal_uart_handle_t *huart)
{
    (void)receive_next(huart);
}
