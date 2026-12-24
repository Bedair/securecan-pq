/* Board functions that need no module of their own: start-up, LED, time. */
#ifndef BOARD_H
#define BOARD_H

#include <stdint.h>

/* Runs the CubeMX2 initialisation and starts the cycle counter. Never returns if it fails. */
void board_init(void);

/* Toggles LD1 every half_period_ms; call from the main loop. */
void board_blink(uint32_t half_period_ms);

uint32_t board_millis(void);

/* DWT cycle counter: one count per core clock (144 MHz), wraps after 29.8 s. */
uint32_t board_cycles(void);

#endif
