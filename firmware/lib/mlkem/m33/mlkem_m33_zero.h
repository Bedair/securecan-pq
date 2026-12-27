/* Clearing memory for ML-KEM: the library wipes all its intermediate values, and the C library's memset() writes them
 * byte by byte. Selected with MLK_CONFIG_CUSTOM_ZEROIZE in mlkem_config.h. */
#ifndef MLKEM_M33_ZERO_H
#define MLKEM_M33_ZERO_H

#include <stddef.h>
#include <stdint.h>

/* The compiler never drops a volatile asm, so the memory is cleared even if nothing reads it afterwards. */
static inline void mlkem_m33_zero(void *buf, size_t len)
{
  uint8_t *p = buf;

  while (len > 0U && ((uintptr_t)p % 4U != 0U || len < 32U))
  {
    *(volatile uint8_t *)p++ = 0;
    len--;
  }
  if (len > 0U)
  {
    uint32_t blocks = len / 32U;

    __asm__ volatile(
        "mov r2, #0\n mov r3, #0\n mov r4, #0\n mov r5, #0\n mov r6, #0\n mov r8, #0\n mov r9, #0\n mov r10, #0\n"
        "1: stmia %0!, {r2, r3, r4, r5, r6, r8, r9, r10}\n"
        "subs %1, #1\n"
        "bne 1b"
        : "+r"(p), "+r"(blocks) : : "r2", "r3", "r4", "r5", "r6", "r8", "r9", "r10", "cc", "memory");
    for (len %= 32U; len > 0U; len--)
    {
      *(volatile uint8_t *)p++ = 0;
    }
  }
}

#endif
