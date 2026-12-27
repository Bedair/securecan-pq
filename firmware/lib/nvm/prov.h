/* The PROV command: receives the keys over the CLI and stores them. tools/provision.py uses it.
 *
 *   PROV STATUS                 state of the key slots, key versions, trust anchor
 *   PROV BEGIN <A|B> <vA> <vB>  start; must name this node. The versions of both nodes' keys; their sum
 *                               must be higher than that of the stored ones
 *   PROV DATA <offset> <hex>    next bytes of nvm_keys_t, up to 64, in order
 *   PROV COMMIT <sha256 hex>    check all 3648 bytes against the hash, then write them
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
    bool stored;       /* The key slots have changed: load the keys again */
    const char *state; /* "OK", or the reason */
    uint32_t received; /* Bytes so far */
    uint32_t versions[2]; /* After STATUS: of the stored keys, 0 if there are none */
    bool anchor;          /* After STATUS: the trust anchor is there */
} prov_answer_t;

/* args is the text after "PROV". */
prov_answer_t prov_command(char node, const char *args, uint32_t now_ms);

void prov_poll(uint32_t now_ms);

#endif
