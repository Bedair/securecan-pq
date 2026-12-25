/* can_link's hardware port: FDCAN1 as configured in CubeMX2 (500 kbit/s, 2 Mbit/s, delay
 * compensation). The filters and the mode are set here, because they depend on the program. */
#include "board.h"
#include "can_link.h"
#include "can_link_port.h"
#include "mx_fdcan1.h"

_Static_assert(CAN_LINK_MAX_RX_IDS == 4U, "must match the standard filters allocated in CubeMX2");

bool can_port_start(bool loopback, const uint32_t *rx_ids, size_t rx_id_count)
{
    hal_fdcan_handle_t *can = mx_fdcan1_gethandle();

    for (uint32_t i = 0; i < CAN_LINK_MAX_RX_IDS; i++) {
        bool used = i < rx_id_count;
        const hal_fdcan_filter_t filter = {
            .id_type = HAL_FDCAN_ID_STANDARD,
            .filter_index = i,
            .filter_type = HAL_FDCAN_FILTER_TYPE_DUAL,
            .filter_config = used ? HAL_FDCAN_FILTER_TO_RX_FIFO_0 : HAL_FDCAN_FILTER_DISABLE,
            .filter_id1 = used ? rx_ids[i] : 0U,
            .filter_id2 = used ? rx_ids[i] : 0U,
        };
        if (HAL_FDCAN_SetFilter(can, &filter) != HAL_OK) {
            return false;
        }
    }
    if (HAL_FDCAN_SetMode(can, loopback ? HAL_FDCAN_MODE_INTERNAL_LOOPBACK
                                        : HAL_FDCAN_MODE_NORMAL) != HAL_OK) {
        return false;
    }
    return HAL_FDCAN_Start(can) == HAL_OK;
}

bool can_port_send(uint32_t id, uint8_t dlc, const uint8_t *data)
{
    hal_fdcan_tx_header_t header = {0};

    header.b.identifier = id;
    header.b.identifier_type = HAL_FDCAN_ID_STANDARD;
    header.b.frame_type = HAL_FDCAN_FRAME_DATA;
    header.b.data_length = (hal_fdcan_data_length_code_t)dlc;
    header.b.frame_format = HAL_FDCAN_HEADER_FRAME_FORMAT_FD_CAN;
    header.b.bit_rate_switch = HAL_FDCAN_BIT_RATE_SWITCH_ON;
    return HAL_FDCAN_ReqTransmitMsgFromFIFOQ(mx_fdcan1_gethandle(), &header, data) == HAL_OK;
}

bool can_port_tx_idle(void)
{
    return HAL_FDCAN_GetTxFifoFreeLevel(mx_fdcan1_gethandle()) == HAL_FDCAN_TX_FIFO_FREE_LEVEL_3;
}

void can_port_read_status(can_port_status_t *status)
{
    const hal_fdcan_handle_t *can = mx_fdcan1_gethandle();
    hal_fdcan_error_counters_t counters;
    hal_fdcan_protocol_status_t protocol;

    (void)HAL_FDCAN_GetErrorCounters(can, &counters);
    (void)HAL_FDCAN_GetProtocolStatus(can, &protocol);
    status->new_errors = (uint8_t)counters.global_cnt;
    status->tec = (uint8_t)counters.tx_error_cnt;
    status->rec = (uint8_t)counters.rx_error_cnt;
    status->arb_error = (uint8_t)protocol.last_error_code;
    status->data_error = (uint8_t)protocol.data_last_error_code;
    status->tdc = (uint8_t)protocol.tdc_value;
    status->bus_off = protocol.bus_off != HAL_FDCAN_BUS_OFF_FLAG_RESET;
}

void can_port_recover(void)
{
    (void)HAL_FDCAN_Recover(mx_fdcan1_gethandle());
}

/* Interrupt context: move frames out of the 3-element hardware FIFO, nothing else. */
void HAL_FDCAN_RxFifo0Callback(hal_fdcan_handle_t *hfdcan, uint32_t interrupts)
{
    hal_fdcan_rx_header_t header;
    uint8_t data[CAN_LINK_MAX_DATA];
    uint32_t received_at = board_cycles();

    if ((interrupts & HAL_FDCAN_IT_RX_FIFO_0_MSG_LOST) != 0U) {
        can_link_isr_hw_lost();
    }
    while (HAL_FDCAN_GetReceivedMessage(hfdcan, HAL_FDCAN_RX_FIFO_0, &header, data) == HAL_OK) {
        can_link_isr_received(header.b.identifier, (uint8_t)header.b.data_length, data, received_at);
    }
}
