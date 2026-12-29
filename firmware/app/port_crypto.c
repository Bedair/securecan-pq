/* Hardware ports of cmac_hw (AES block), kdf (HASH block) and trng (RNG block), over HAL2.
 * All polled: one operation takes microseconds. */
#include "port_crypto.h"

#include <string.h>

#include "cmac_hw_port.h"
#include "kdf_port.h"
#include "mx_aes.h"
#include "mx_hash.h"
#include "mx_rng.h"
#include "secmem.h"
#include "trng_port.h"

#define TIMEOUT_MS 10U /* Far above any operation here; expires only on a hardware fault */

/* --- AES --- */

static bool aes_start(void)
{
    /* The generated code selects ECB, which is all CMAC needs. Byte swapping lets the block take
     * the message bytes in memory order. */
    hal_aes_handle_t *aes = mx_aes_init();

    return aes != NULL && HAL_AES_SetDataSwapping(aes, HAL_AES_DATA_SWAPPING_BYTE) == HAL_OK;
}

bool aes_port_set_key(const uint32_t key[8])
{
    return HAL_AES_SetNormalKey(mx_aes_gethandle(), HAL_AES_KEY_SIZE_256BIT, key) == HAL_OK;
}

bool aes_port_encrypt(uint32_t block[4])
{
    return HAL_AES_Encrypt(mx_aes_gethandle(), block, 16U, block, TIMEOUT_MS) == HAL_OK;
}

void aes_port_clear(void)
{
    mx_aes_deinit(); /* Resets the block, which clears its key registers */
    (void)aes_start(); /* If this fails, the next operation reports it */
}

/* --- HASH --- */

typedef hal_status_t (*hash_update_t)(hal_hash_handle_t *hash, const void *data, uint32_t len,
                                      uint32_t timeout_ms);

static bool hash_feed(hash_update_t update, const kdf_part_t *parts, size_t count)
{
    static const uint8_t nothing[4];
    hal_hash_handle_t *hash = mx_hash_gethandle();
    /* Starts the message even if all parts are empty. */
    bool ok = update(hash, nothing, 0U, TIMEOUT_MS) == HAL_OK;

    for (size_t i = 0; ok && i < count; i++) {
        if (parts[i].len > 0U) {
            ok = update(hash, parts[i].data, (uint32_t)parts[i].len, TIMEOUT_MS) == HAL_OK;
        }
    }
    return ok;
}

bool hash_port_sha256(const kdf_part_t *parts, size_t count, uint8_t digest[KDF_HASH_BYTES])
{
    const hal_hash_config_t config = {.data_swapping = HAL_HASH_DATA_SWAP_BYTE,
                                      .algorithm = HAL_HASH_ALGO_SHA256};
    hal_hash_handle_t *hash = mx_hash_gethandle();
    uint32_t len = 0;

    return HAL_HASH_SetConfig(hash, &config) == HAL_OK &&
           hash_feed(HAL_HASH_Update, parts, count) &&
           HAL_HASH_Finish(hash, digest, KDF_HASH_BYTES, &len, TIMEOUT_MS) == HAL_OK &&
           len == KDF_HASH_BYTES;
}

bool hash_port_hmac(const uint8_t *key, size_t key_len, const kdf_part_t *parts, size_t count,
                    uint8_t mac[KDF_HASH_BYTES])
{
    const hal_hash_hmac_config_t config = {.data_swapping = HAL_HASH_DATA_SWAP_BYTE,
                                           .algorithm = HAL_HASH_ALGO_SHA256,
                                           .p_hmac_key = (uint8_t *)key, /* Only read */
                                           .key_size_byte = (uint32_t)key_len};
    hal_hash_handle_t *hash = mx_hash_gethandle();
    uint32_t len = 0;

    return HAL_HASH_HMAC_SetConfig(hash, &config) == HAL_OK &&
           hash_feed(HAL_HASH_HMAC_Update, parts, count) &&
           HAL_HASH_HMAC_Finish(hash, mac, KDF_HASH_BYTES, &len, TIMEOUT_MS) == HAL_OK &&
           len == KDF_HASH_BYTES;
}

/* The same block without the HAL, which takes far longer to prepare a hash than the block to compute it. For
 * the thousands of 55-byte hashes of an LMS signature. Leaves its input in the block: not for secrets. */
bool port_crypto_sha256_public(const kdf_part_t *parts, size_t count, uint8_t digest[KDF_HASH_BYTES])
{
    uint32_t words[16];
    uint32_t used = 0;
    uint32_t start = DWT->CYCCNT;

    HASH->CR = HASH_CR_ALGO_1 | HASH_CR_ALGO_0 | HASH_CR_DATATYPE_1 | HASH_CR_INIT; /* SHA-256, bytes */
    for (size_t i = 0; i < count; i++) {
        const uint8_t *from = parts[i].data;
        size_t left = parts[i].len;

        while (left > 0U) {
            size_t n = sizeof words - used < left ? sizeof words - used : left;

            memcpy((uint8_t *)words + used, from, n);
            used += (uint32_t)n;
            from += n;
            left -= n;
            if (used == sizeof words) {
                for (uint32_t w = 0; w < 16U; w++) {
                    HASH->DIN = words[w]; /* The bus waits while the block is busy */
                }
                used = 0;
            }
        }
    }
    for (uint32_t w = 0; w < (used + 3U) / 4U; w++) {
        HASH->DIN = words[w];
    }
    HASH->STR = (used % 4U) * 8U; /* Valid bits in the last word */
    HASH->STR |= HASH_STR_DCAL;   /* The block adds the padding */
    while ((HASH->SR & HASH_SR_DCIS) == 0U) {
        if (DWT->CYCCNT - start > 10U * SystemCoreClock / 1000U) {
            return false;
        }
    }
    for (uint32_t w = 0; w < 8U; w++) {
        words[w] = __REV(HASH->HR[w]);
    }
    memcpy(digest, words, KDF_HASH_BYTES);
    return true;
}

void hash_port_clear(void)
{
    mx_hash_deinit(); /* Resets the block, which clears the digest registers */
    secmem_zero(mx_hash_gethandle(), sizeof(hal_hash_handle_t)); /* May hold up to 3 input bytes */
    (void)mx_hash_init(); /* If this fails, the next operation reports it */
}

/* --- RNG --- */

static bool rng_start(void)
{
    hal_rng_handle_t *rng = mx_rng_init();

    /* mx_rng_init() ignores the result of the configuration step, so check the state as well. */
    return rng != NULL && HAL_RNG_GetState(rng) == HAL_RNG_STATE_IDLE &&
           LL_RNG_IsActiveFlag_SECS(RNG) == 0U && LL_RNG_IsActiveFlag_CECS(RNG) == 0U;
}

bool trng_port_read(uint32_t *words, size_t count)
{
    hal_rng_handle_t *rng = mx_rng_gethandle();

    /* The HAL stops on a seed error but only notes a clock error, so ask for both. */
    if (HAL_RNG_GenerateRandomNumber(rng, words, (uint32_t)count, TIMEOUT_MS) != HAL_OK ||
        HAL_RNG_GetLastErrorCodes(rng) != HAL_RNG_ERROR_NONE) {
        return false;
    }
    /* A fault during the last words shows only now. */
    if (LL_RNG_IsActiveFlag_SEIS(RNG) != 0U || LL_RNG_IsActiveFlag_SECS(RNG) != 0U ||
        LL_RNG_IsActiveFlag_CEIS(RNG) != 0U || LL_RNG_IsActiveFlag_CECS(RNG) != 0U) {
        return false;
    }
    /* The data register reads 0 when it holds no valid data. */
    for (size_t i = 0; i < count; i++) {
        if (words[i] == 0U) {
            return false;
        }
    }
    return true;
}

bool trng_port_recover(void)
{
    /* For a seed error, ST's sequence can also switch off a failed noise source. */
    if (LL_RNG_IsActiveFlag_SECS(RNG) != 0U &&
        HAL_RNG_RecoverSeedError(mx_rng_gethandle()) == HAL_OK) {
        LL_RNG_ClearFlag_SEIS(RNG);
        return true;
    }
    mx_rng_deinit();
    return rng_start();
}

bool port_crypto_rng_config_ok(void)
{
    return (RNG->CR & ~(RNG_CR_RNGEN | RNG_CR_CONDRST | RNG_CR_CONFIGLOCK)) ==
               RNG_CAND_NIST_CR_VALUE &&
           RNG->NSCR == RNG_CAND_NIST_NSCR_VALUE &&
           RNG->HTCR[0] == RNG_CAND_NIST_HTCR_VALUE &&
           HAL_RNG_IsEnabledClockErrorDetection(mx_rng_gethandle()) ==
               HAL_RNG_CLOCK_ERROR_DETECTION_ENABLED;
}

void port_crypto_test_rng_clock(bool on)
{
    /* In this design the RNG is the only user of the HSI/3 clock. */
    if (on) {
        (void)HAL_RCC_HSIDIV3_Enable();
    } else {
        (void)HAL_RCC_HSIDIV3_Disable();
    }
}

bool port_crypto_init(void)
{
    return aes_start() && mx_hash_init() != NULL && rng_start();
}
