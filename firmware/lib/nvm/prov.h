/* The PROV command: receives the keys over the CLI and stores them. tools/provision.py uses it.
 *
 *   PROV STATUS                 state of the key page
 *   PROV BEGIN <A|B>            start; must name this node
 *   PROV DATA <offset> <hex>    next bytes of own_dk || peer_ek, up to 64, in order
 *   PROV COMMIT <sha256 hex>    check all 3584 bytes against the hash, then write the page
 *   PROV ABORT
 *
 * The bytes received are never sent back. They are cleared after COMMIT, ABORT, any error, or 5 s
 * without a command. */
#ifndef PROV_H
#define PROV_H

#include <stdbool.h>
#include <stdint.h>

#define PROV_MAX_CHUNK  64U
#define PROV_TIMEOUT_MS 5000U

typedef struct {
    bool ok;
    bool stored;       /* The key page was written: load the keys again */
    const char *state; /* "OK", or the reason */
    uint32_t received; /* Bytes so far */
} prov_answer_t;

/* args is the text after "PROV". */
prov_answer_t prov_command(char node, const char *args, uint32_t now_ms);

void prov_poll(uint32_t now_ms);

#endif
