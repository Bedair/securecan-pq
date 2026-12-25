#include "check.h"
#include "metrics.h"

int main(void)
{
    uint32_t even[] = {9, 1, 4, 6};
    uint32_t odd[] = {7, UINT32_MAX, 0};
    uint32_t one[] = {5};
    uint32_t big[] = {UINT32_MAX, UINT32_MAX - 2U};
    uint32_t stack[16];
    metrics_summary_t s = metrics_summarise(even, 4);

    CHECK(s.median == 5U && s.min == 1U && s.max == 9U);
    s = metrics_summarise(odd, 3);
    CHECK(s.median == 7U && s.min == 0U && s.max == UINT32_MAX);
    s = metrics_summarise(one, 1);
    CHECK(s.median == 5U && s.min == 5U && s.max == 5U);
    CHECK(metrics_summarise(big, 2).median == UINT32_MAX - 1U);

    metrics_load_t load;
    metrics_load_init(&load, 1000);
    CHECK(metrics_load_take(&load) == 0U);
    metrics_load_pass(&load, 5000); /* A slow window comes first */
    for (int i = 0; i < 20; i++) {
        metrics_load_pass(&load, 100);
    }
    (void)metrics_load_take(&load);
    for (int i = 0; i < 100; i++) {
        metrics_load_pass(&load, 100);
    }
    CHECK(metrics_load_take(&load) == 0U); /* All quiet */
    for (int i = 0; i < 80; i++) {
        metrics_load_pass(&load, 100); /* 8000 idle, then 2000 of which 100 are the pass itself */
    }
    metrics_load_pass(&load, 2000);
    CHECK(metrics_load_take(&load) == 1900U);
    for (int i = 0; i < 100; i++) {
        metrics_load_pass(&load, 125); /* A short interrupt in every pass */
    }
    CHECK(metrics_load_take(&load) == 2000U);
    metrics_load_pass(&load, 4000000000U); /* No overflow */
    CHECK(metrics_load_take(&load) == 10000U);

    stack[0] = 1;
    stack[15] = 2;
    metrics_stack_paint(stack + 1, stack + 15);
    CHECK(stack[0] == 1U && stack[15] == 2U);
    CHECK(metrics_stack_lowest(stack + 1, stack + 15) == stack + 15);
    stack[9] = 0;
    stack[12] = 0;
    CHECK(metrics_stack_lowest(stack + 1, stack + 15) == stack + 9);
    return 0;
}
