#include "mlkem_probe.h"

/* The library's own way to the backend headers */
#include "mlkem_config.h"
#include "src/common.h"

static int unused; /* The backend always succeeds */

static void run_keccak(uint32_t *b) { unused = mlk_keccak_f1600_x1_native((uint64_t *)(void *)b); }
static void run_keccak_x4(uint32_t *b) { unused = mlk_keccak_f1600_x4_native((uint64_t *)(void *)b); }

static void run_absorb(uint32_t *b)
{
    const uint8_t *data = (const uint8_t *)(b + 200);

    unused = mlk_keccakf1600_xor_bytes_x4_native((uint64_t *)(void *)b, data, data + 136, data + 272, data + 408, 0, 33);
}

static void run_squeeze(uint32_t *b)
{
    uint8_t *data = (uint8_t *)(b + 200);

    unused = mlk_keccakf1600_extract_bytes_x4_native((uint64_t *)(void *)b, data, data + 136, data + 272, data + 408, 0,
                                                     128);
}

const probe_t PROBES[] = {{"keccak", run_keccak}, {"keccak_x4", run_keccak_x4}, {"absorb_x4", run_absorb},
                          {"squeeze_x4", run_squeeze}};
const uint32_t PROBE_COUNT = sizeof PROBES / sizeof PROBES[0];
