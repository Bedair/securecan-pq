#include "metrics.h"

#define PATTERN 0xA5C35A3CU

metrics_summary_t metrics_summarise(uint32_t *samples, size_t count)
{
    for (size_t i = 1; i < count; i++) {
        uint32_t value = samples[i];
        size_t j = i;

        for (; j > 0U && samples[j - 1U] > value; j--) {
            samples[j] = samples[j - 1U];
        }
        samples[j] = value;
    }
    uint32_t low = samples[(count - 1U) / 2U];
    uint32_t high = samples[count / 2U];

    return (metrics_summary_t){low + (high - low) / 2U, samples[0], samples[count - 1U]};
}

void metrics_stack_paint(uint32_t *low, uint32_t *high)
{
    for (volatile uint32_t *p = low; p < high; p++) {
        *p = PATTERN;
    }
}

const uint32_t *metrics_stack_lowest(const uint32_t *low, const uint32_t *high)
{
    const volatile uint32_t *p = low;

    while (p < high && *p == PATTERN) {
        p++;
    }
    return (const uint32_t *)p;
}
