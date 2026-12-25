/* Benchmark statistics, stack watermark, processor load. */
#ifndef METRICS_H
#define METRICS_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint32_t median; /* Of an even count: mean of the two middle values, rounded down */
    uint32_t min;
    uint32_t max;
} metrics_summary_t;

/* Sorts samples in place. count must be at least 1. */
metrics_summary_t metrics_summarise(uint32_t *samples, size_t count);

/* Processor load with an idle-loop counter. The main loop passes faster when there is nothing to do, so
 * the number of passes in a time, compared with that in a quiet time, gives the idle share. The quiet
 * time is the fastest window so far. Interrupts slow the passes down and therefore count as load, except
 * for what also happens in a quiet window: polling, and the 1 ms tick. */
typedef struct {
    uint32_t window; /* Length of a window in cycles, shorter than the pauses between work */
    uint32_t window_passes;
    uint32_t window_cycles;
    uint32_t quiet_passes; /* The fastest window */
    uint32_t quiet_cycles;
    uint32_t passes; /* Since the last metrics_load_take() */
    uint32_t cycles;
} metrics_load_t;

void metrics_load_init(metrics_load_t *load, uint32_t window_cycles);
void metrics_load_pass(metrics_load_t *load, uint32_t cycles); /* The duration of one pass */

/* Load since the last call, in hundredths of a percent; 0 until the first window is over. Call it
 * before 2^32 cycles have passed. */
uint32_t metrics_load_take(metrics_load_t *load);

/* Fills the unused stack [low, high) with a pattern. */
void metrics_stack_paint(uint32_t *low, uint32_t *high);

/* The lowest word in [low, high) that no longer holds the pattern, or high if all do. */
const uint32_t *metrics_stack_lowest(const uint32_t *low, const uint32_t *high);

#endif
