#include "trng.h"

#include <string.h>

#include "secmem.h"
#include "trng_port.h"

#define CHUNK_WORDS 8U

static uint32_t faults;

static bool read_chunk(uint32_t words[CHUNK_WORDS])
{
    for (uint32_t attempt = 0; attempt < TRNG_ATTEMPTS; attempt++) {
        /* After a fault, only read again once the recovery has worked. */
        if ((attempt == 0U || trng_port_recover()) && trng_port_read(words, CHUNK_WORDS)) {
            return true;
        }
        faults++;
    }
    return false;
}

int randombytes(uint8_t *buf, size_t n)
{
    uint32_t words[CHUNK_WORDS];
    bool ok = true;

    for (size_t done = 0; ok && done < n;) {
        size_t len = n - done < sizeof words ? n - done : sizeof words;

        ok = read_chunk(words);
        if (ok) {
            memcpy(buf + done, words, len);
            done += len;
        }
    }
    secmem_zero(words, sizeof words);
    if (!ok) {
        secmem_zero(buf, n);
    }
    return ok ? 0 : -1;
}

uint32_t trng_faults(void)
{
    return faults;
}
