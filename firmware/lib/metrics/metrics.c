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

void metrics_load_init(metrics_load_t *load, uint32_t window_cycles)
{
    *load = (metrics_load_t){.window = window_cycles};
}

void metrics_load_pass(metrics_load_t *load, uint32_t cycles)
{
    load->passes++;
    load->cycles += cycles;
    load->window_passes++;
    load->window_cycles += cycles;
    if (load->window_cycles >= load->window) {
        /* Passes per cycle, compared without a division. */
        if ((uint64_t)load->window_passes * load->quiet_cycles >=
            (uint64_t)load->quiet_passes * load->window_cycles) {
            load->quiet_passes = load->window_passes;
            load->quiet_cycles = load->window_cycles;
        }
        load->window_passes = 0;
        load->window_cycles = 0;
    }
}

uint32_t metrics_load_take(metrics_load_t *load)
{
    uint32_t idle = 10000U;

    if (load->quiet_passes > 0U && load->cycles > 0U) {
        /* The cycles these passes would have taken in a quiet time. */
        uint64_t quiet = (uint64_t)load->passes * load->quiet_cycles / load->quiet_passes;

        idle = (uint32_t)(quiet * 10000U / load->cycles);
    }
    load->passes = 0;
    load->cycles = 0;
    return idle < 10000U ? 10000U - idle : 0U;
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
