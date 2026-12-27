/* Firmware update over CAN FD and UART (docs/spec.md, "Firmware update"), with services in the style of UDS.
 *
 *   request                                      answer
 *   34 manifest signature                        74 20 <most data bytes per block: 2, high byte first>
 *   36 <block> <data>                            76 <block>
 *   37                                           77
 *   31 01 F0 01                                  71 01 F0 01, then the node restarts with the new image
 *                                                7F <service> <UDS code> <image_code_t>
 *
 * Blocks count 1 to 255, then 0. All blocks but the last have UPD_BLOCK_BYTES of data. A block that comes twice is
 * answered twice and written once.
 *
 * Node A is the PC's gateway: it takes each request over the UART, passes it to node B or keeps it for itself, and
 * gives the answer back. On CAN a request or answer ends with a counter (4) and 8 bytes of CMAC under the session
 * key over "SecureCAN-PQ upd" || sender || message || counter.
 *
 * The running image is never touched, except for its CONFIRMED mark. Main loop only. Call upd_poll() in every pass;
 * it does at most one page erase, one write of UPD_WRITE_BYTES, or one hash over the image. */
#ifndef UPDATE_H
#define UPDATE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "handshake.h"
#include "image.h"
#include "isotp.h"

#define UPD_BLOCK_BYTES 2048U
#define UPD_WRITE_BYTES 1024U
#define UPD_MAX_REQUEST (2U + UPD_BLOCK_BYTES)
#define UPD_MAX_ANSWER  4U
#define UPD_SEAL_BYTES  (4U + HS_TAG_BYTES)

#define UPD_HASHES_PER_POLL 256U
#define UPD_IDLE_US    30000000U /* A download without a new request for this long is given up */
#define UPD_ANSWER_US  4000000U  /* Gateway: until node B's answer */
#define UPD_CLI_US     5000000U  /* Gateway: between two parts of a request from the PC */
#define UPD_RESTART_US 50000U    /* From the answer to 31 to the restart */

enum { /* Services */
    UPD_ACTIVATE = 0x31,
    UPD_DOWNLOAD = 0x34,
    UPD_DATA = 0x36,
    UPD_EXIT = 0x37,
    UPD_NEGATIVE = 0x7F
};

typedef struct {
    const char *state; /* "CHECKED", "ERASED", "COMPLETE", "ACTIVATED", "REJECTED", "CONFIRMED" */
    image_code_t code;
    uint32_t version;  /* Of the image it is about */
    uint32_t security;
    uint32_t cycles;   /* Computing time of the signature check, or of the final check of the whole image */
    uint32_t total_us; /* Since the request for the download */
} upd_event_t;

typedef struct {
    char node; /* 'A' or 'B' */
    hs_t *hs;
    isotp_t *tp;
    lms_hash_t hash;
    uint32_t (*cycles)(void);
    image_code_t (*may_restart)(void); /* IMAGE_OK at standstill and with nothing else under way */
    void (*restart)(void);
    void (*event)(const upd_event_t *event);
    void (*answer)(char from, const uint8_t *answer, size_t len); /* Node A: for the PC */
} upd_config_t;

typedef struct { /* Private */
    upd_config_t config;
    /* Server: this node's own update */
    enum { UPD_IDLE, UPD_CHECKING, UPD_ERASING, UPD_RECEIVING, UPD_WRITING, UPD_VERIFYING, UPD_READY,
           UPD_RESTARTING } phase;
    uint32_t started;
    uint32_t since; /* Latest request, or start of RESTARTING */
    image_header_t header;
    uint8_t signature[LMS_HSS_H15_W8_BYTES];
    lms_verify_t check;
    uint32_t cycles;
    uint32_t page;
    uint32_t received; /* Bytes of the image in flash */
    uint32_t block_len;
    uint32_t written;  /* Of the block */
    uint8_t block;     /* Latest one taken */
    uint8_t answer[UPD_MAX_ANSWER + UPD_SEAL_BYTES];
    uint32_t answer_len; /* 0: none waits */
    uint32_t rejected[IMAGE_CODES];
    /* Gateway, on node A */
    enum { GW_IDLE, GW_FILLING, GW_SENDING, GW_WAITING } gateway;
    char target;
    uint32_t request_len;
    uint32_t gateway_since;
    /* Seal */
    uint32_t sent_counter;
    uint32_t seen_counter;
    /* Domain, sender, message, counter, tag. The message starts at an odd place, so that the data of a block is
     * aligned for the flash. */
    _Alignas(4) uint8_t work[1U + 16U + 1U + UPD_MAX_REQUEST + UPD_SEAL_BYTES];
} upd_t;

typedef struct {
    uint32_t version; /* 0 if the running program has no manifest */
    uint32_t security;
    uint32_t least_security;
    bool confirmed;
} upd_running_t;

typedef struct {
    bool ok;
    const char *state;
    uint32_t received;
} upd_cli_answer_t;

void upd_init(upd_t *upd, const upd_config_t *config);
void upd_poll(upd_t *upd, uint32_t now_us);

/* A received ISO-TP message. False if it is none of ours. The caller releases it. */
bool upd_receive(upd_t *upd, const uint8_t *msg, size_t len, uint32_t now_us);

/* When hs_session_number() has changed: the counters start again. */
void upd_session_changed(upd_t *upd);

/* The first handshake has succeeded: the running image stays, and its security version becomes the least. */
void upd_confirm(upd_t *upd);

/* Node A: a request from the PC. args: "BEGIN <A|B>", "DATA <offset> <hex>", "SEND <sha256 hex>". */
upd_cli_answer_t upd_cli(upd_t *upd, const char *args, uint32_t now_us);

upd_running_t upd_running(void);

/* A download is under way: how much of it has arrived. 0 of 0 if there is none. */
void upd_progress(const upd_t *upd, uint32_t *received, uint32_t *size);

/* Images with this verdict since the last reset of the counters. */
uint32_t upd_verdicts(const upd_t *upd, image_code_t code);
void upd_reset_counters(upd_t *upd);

#endif
