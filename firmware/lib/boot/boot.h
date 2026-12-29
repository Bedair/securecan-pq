/* The bootloader's choice. An image may be started if the node has checked it completely and it is either
 * confirmed, or activated and never started before. Of those, the highest version that is still intact wins.
 *
 * An image gets its STARTED mark before its first start. If it resets before it has confirmed itself, it is
 * therefore out of the running, and the previous one comes back. */
#ifndef BOOT_H
#define BOOT_H

#include <stdbool.h>

#include "image.h"

#define BOOT_HASHES_PER_STEP 256U

typedef struct {
    enum {
        BOOT_START,  /* The image in the running bank */
        BOOT_SWAP,   /* The one in the other bank: swap and reset, then ask again */
        BOOT_NOTHING /* There is no image to start */
    } action;
    bool trial; /* With BOOT_START: its only try */
} boot_choice_t;

/* idle is called between the steps of the signature check, at least every 2 ms. can_swap: false if swapping has
 * turned out not to work. */
boot_choice_t boot_choose(char node, bool can_swap, lms_hash_t hash, void (*idle)(void));

#endif
