# Pin map: NUCLEO-C562RE, both nodes

Set in CubeMX2 (`firmware/cubemx/securecan.ioc2`). To change a pin, change it there and regenerate.

| Pin | Function | Setting | Connected to |
| --- | --- | --- | --- |
| PB9 | FDCAN1_TX | AF9 | CAN transceiver (solder bridge SB34) |
| PB8 | FDCAN1_RX | AF9 | CAN transceiver (SB36) |
| PE2 | Transceiver mode | Output, LOW from start-up | LOW = normal, HIGH = standby (SB32) |
| PA2 | USART2_TX | AF7, 921600 8N1 | ST-LINK virtual COM port (SB26) |
| PA3 | USART2_RX | AF7 | ST-LINK virtual COM port (SB12) |
| PA5 | Green LED LD1 | Output, HIGH = on | LED (SB8); also ARDUINO D13 |
| PC13 | User button B1 | Input, no pull, pressed = HIGH | **Never make this pin an output**: pressing the button could short it |
| PH0, PH1 | HSE crystal | 24 MHz | Crystal X3 |
| PA13, PA14 | SWDIO, SWCLK | | ST-LINK debugger |
| PB3 | SWO | | ST-LINK debugger |

TIM2 has no pin. On node B it is the 200 ms fail-safe timer: 1 MHz, interrupt priority 0, above CAN (1)
and USART (2).

## CAN bus

| CN18 pin | Signal | Wiring |
| --- | --- | --- |
| 1 | CANH | To pin 1 of the other board |
| 2 | CANL | To pin 2 of the other board |
| 3 | GND | To pin 3 of the other board |

Jumper **JP9 must be fitted on both boards**. It connects the 120 Ω termination R29. With power off,
CANH to CANL should measure about 60 Ω. Without termination the bus does not work at all; see
`phase2.md`.

Sources: ST UM3615 (board manual), checked against the generated code.
