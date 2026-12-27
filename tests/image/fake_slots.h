/* image's hardware port for the host tests: the slots of two nodes in RAM, which can lose power at any write or
 * erase, and a maker of signed images. */
#ifndef FAKE_SLOTS_H
#define FAKE_SLOTS_H

#include "image.h"

#define FAKE_SLOT_BYTES (IMAGE_PORT_SLOT_PAGES * IMAGE_PORT_PAGE)

typedef struct {
    _Alignas(16) uint8_t slot[2][FAKE_SLOT_BYTES]; /* As they are built in */
    _Alignas(16) uint8_t log[2][IMAGE_PORT_PAGE];
    _Alignas(16) uint8_t anchor[256];
    uint32_t running;    /* 0 or 1: exchanged by a swap */
    uint32_t operations; /* Writes and erases so far */
    uint32_t cut_at;     /* At this one the power fails half-way; 0: never */
    uint32_t fail_at;    /* This one reports an error; 0: never */
    uint32_t spoil_at;   /* This write reports success, but one bit is wrong; 0: never */
    bool cut;            /* The power is off: nothing works until fake_power_on() */
    const uint8_t *damaged; /* 16 bytes that cannot be read, or NULL */
} fake_flash_t;

extern fake_flash_t fake[2];
extern int fake_node; /* Whose flash the port functions mean */

void fake_reset(int node, char firmware_anchor); /* Erased, but for the anchor */
void fake_power_on(int node);

/* The image as the PC sends it: an image_header_t and its content. */
typedef struct {
    image_header_t header;
    uint8_t content[60000];
} fake_image_t;

void fake_make(fake_image_t *image, char node, uint32_t version, uint32_t security, uint32_t size);
void fake_sign(fake_image_t *image);
/* Puts it into a bank with the marks up to and including last. */
void fake_install(int node, image_bank_t bank, const fake_image_t *image, image_mark_t last);

#endif
