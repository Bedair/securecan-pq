/* Handling of secret memory: clearing it for certain, comparing it in constant time. */
#ifndef SECMEM_H
#define SECMEM_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* Clears memory. The barrier tells the compiler that the zeros are read, so it cannot drop them. */
static inline void secmem_zero(void *buf, size_t len)
{
    memset(buf, 0, len);
    __asm__ volatile("" : : "r"(buf) : "memory");
}

/* Compares in a time that depends only on len. */
static inline bool secmem_equal(const void *a, const void *b, size_t len)
{
    const volatile uint8_t *x = a;
    const volatile uint8_t *y = b;
    uint8_t diff = 0;

    for (size_t i = 0; i < len; i++) {
        diff |= (uint8_t)(x[i] ^ y[i]);
    }
    return diff == 0U;
}

#endif
