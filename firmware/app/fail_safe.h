/* Node B's output and its fail-safe. A hardware timer (TIM2) runs out 200 ms after the last valid frame
 * arrived. Its interrupt, the most urgent one, sets the safe output itself: speed 0, brake applied, LD1
 * blinking fast. So nothing the main loop does, such as an ML-KEM calculation, can delay it. */
#ifndef FAIL_SAFE_H
#define FAIL_SAFE_H

#include <stdbool.h>
#include <stdint.h>

#define FAIL_SAFE_US 200000U

typedef struct {
    uint32_t tripped_us; /* From the arrival of the last valid frame to the safe output */
    uint32_t seen_us;    /* ... to the main loop noticing: when a check in the main loop would act */
} fail_safe_trip_t;

/* Starts in the fail-safe state. False if the timer does not start; the output then stays safe. */
bool fail_safe_init(void);

/* A valid frame arrived at received_at (board_cycles). Ends the fail-safe and restarts the timer.
 * False if the frame is itself older than FAIL_SAFE_US; then nothing changes. */
bool fail_safe_feed(uint32_t received_at);

/* Sets the output, unless in fail-safe. */
void fail_safe_output(uint32_t speed, bool brake);

/* Enters the fail-safe now, without waiting for the timer. */
void fail_safe_force(void);

bool fail_safe_active(void);
uint32_t fail_safe_speed(void); /* The output as it is */
bool fail_safe_brake(void);

/* True once after the timer has run out. */
bool fail_safe_take_trip(fail_safe_trip_t *trip);

/* Since the last valid frame arrived. */
uint32_t fail_safe_gap_us(void);

#endif
