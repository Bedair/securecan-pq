/* Board functions that need no module of their own: start-up, LED, time. */
#ifndef BOARD_H
#define BOARD_H

#include <stdbool.h>
#include <stdint.h>

/* Runs the CubeMX2 initialisation and starts the cycle counter. Never returns if it fails. */
void board_init(void);

/* Toggles LD1 every half_period_ms; call from the main loop. */
void board_blink(uint32_t half_period_ms);

void board_led(bool on); /* LD1, directly */

/* User button B1, debounced. Call one of the two from the main loop, not both. */
bool board_button_held(void);    /* As long as it is down */
bool board_button_pressed(void); /* True once per press */

/* Standby cuts this node off the CAN bus, as if the cable were pulled. */
void board_can_standby(bool standby);

/* The independent watchdog: resets the chip if it is not refreshed for ms (up to 131 s). Once started it cannot
 * be stopped, but started again with another time. */
void board_watchdog_start(uint32_t ms);
void board_watchdog_refresh(void);

/* For tests: lets it reset the chip after about this time, whatever the chip is doing then. */
void board_reset_in(uint32_t ms);
/* What is left of that time, at least 1, or 0 if there is no such reset to come. */
uint32_t board_reset_left(void);

_Noreturn void board_restart(void);

uint32_t board_millis(void);

/* DWT cycle counter: one count per core clock (144 MHz), wraps after 29.8 s. */
uint32_t board_cycles(void);

/* Microseconds, wraps after 71 minutes. Main loop only; call it at least every 29 s. */
uint32_t board_micros(void);

/* Core clock in Hz, as the clock set-up computed it. */
uint32_t board_core_hz(void);

/* Runs fn and returns the most stack it used, in bytes: everything below the caller's stack
 * pointer, including interrupts that arrived meanwhile. Accurate to about 64 bytes. */
uint32_t board_stack_peak(void (*fn)(void));

/* Stack watermark of the whole program: paint once at the start of main(), then ask at any time for
 * the most bytes used since, counted from the top of the stack. */
void board_stack_paint(void);
uint32_t board_stack_used(void);

#endif
