/* What the bootloader and the main program tell each other, at the very end of RAM, which no linker script gives
 * to anything else. It survives a reset. Nothing here is trusted: it only carries times, and shortens a watchdog. */
#ifndef BOOT_INFO_H
#define BOOT_INFO_H

#include <stdbool.h>
#include <stdint.h>

#define BOOT_INFO_AT    0x2001FFC0U
#define BOOT_INFO_MAGIC 0x4F465342U /* "BSFO" in memory */

typedef struct {
    uint32_t magic;
    uint32_t check;     /* Of everything below */
    uint32_t boot_us;   /* In the bootloader since the last start, over all bank swaps */
    uint32_t swaps;     /* Bank swaps in a row */
    uint32_t trial;     /* 1: this start is the image's only try */
    uint32_t read_errors;
    uint32_t reset_after_ms; /* Not 0: the RESET command's watchdog, which goes on through a restart */
} boot_info_t;

static inline uint32_t boot_info_check(const boot_info_t *info)
{
    return ~(info->boot_us ^ (info->swaps << 8) ^ (info->trial << 16) ^ (info->read_errors << 20) ^
             (info->reset_after_ms << 4));
}

/* Copies it out and clears it. All zero if there is none. */
static inline boot_info_t boot_info_take(void)
{
    volatile boot_info_t *stored = (volatile boot_info_t *)BOOT_INFO_AT;
    boot_info_t info = *stored;

    stored->magic = 0;
    return info.magic == BOOT_INFO_MAGIC && info.check == boot_info_check(&info) ? info : (boot_info_t){0};
}

static inline void boot_info_leave(boot_info_t info)
{
    info.magic = BOOT_INFO_MAGIC;
    info.check = boot_info_check(&info);
    *(volatile boot_info_t *)BOOT_INFO_AT = info;
}

#endif
