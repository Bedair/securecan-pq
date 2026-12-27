/* For mlkem_test: the functions of the Keccak backend, one by one, to measure their time. */
#ifndef MLKEM_PROBE_H
#define MLKEM_PROBE_H

#include <stdint.h>

#define PROBE_WORDS 400U

typedef struct {
    const char *name;
    void (*run)(uint32_t buffer[PROBE_WORDS]);
} probe_t;

extern const probe_t PROBES[];
extern const uint32_t PROBE_COUNT;

#endif
