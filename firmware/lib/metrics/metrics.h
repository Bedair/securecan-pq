/* Benchmark statistics and stack watermark. */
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

/* Fills the unused stack [low, high) with a pattern. */
void metrics_stack_paint(uint32_t *low, uint32_t *high);

/* The lowest word in [low, high) that no longer holds the pattern, or high if all do. */
const uint32_t *metrics_stack_lowest(const uint32_t *low, const uint32_t *high);

#endif
