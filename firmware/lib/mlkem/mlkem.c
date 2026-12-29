#include "mlkem.h"

#include <string.h>

#include "mlkem_native.h"
#include "secmem.h"

_Static_assert(MLKEM_EK_BYTES == MLKEM768_PUBLICKEYBYTES, "encapsulation key size");
_Static_assert(MLKEM_DK_BYTES == MLKEM768_SECRETKEYBYTES, "decapsulation key size");
_Static_assert(MLKEM_CT_BYTES == MLKEM768_CIPHERTEXTBYTES, "ciphertext size");
_Static_assert(MLKEM_SS_BYTES == MLKEM768_BYTES, "shared secret size");

static mlkem_status_t map_status(int rc)
{
  switch (rc)
  {
    case 0:
      return MLKEM_OK;
    case MLK_ERR_RNG_FAIL:
      return MLKEM_ERR_RNG;
    case MLK_ERR_INVALID_PK:
    case MLK_ERR_INVALID_SK:
      return MLKEM_ERR_KEY;
    default:
      return MLKEM_ERR_INTERNAL;
  }
}

/*
 * On failure the library leaves its outputs either untouched or zeroized. Clearing them first
 * turns that into "always zero", so a caller can never go on with a stale secret.
 */

mlkem_status_t mlkem_keypair(uint8_t ek[MLKEM_EK_BYTES], uint8_t dk[MLKEM_DK_BYTES])
{
  mlkem_status_t status = map_status(mlkem768_native_keypair(ek, dk));

  if (status != MLKEM_OK)
  {
    secmem_zero(ek, MLKEM_EK_BYTES);
    secmem_zero(dk, MLKEM_DK_BYTES);
  }
  return status;
}

mlkem_status_t mlkem_encaps(uint8_t ct[MLKEM_CT_BYTES], uint8_t ss[MLKEM_SS_BYTES],
                            const uint8_t ek[MLKEM_EK_BYTES])
{
  mlkem_status_t status;

  memset(ct, 0, MLKEM_CT_BYTES);
  memset(ss, 0, MLKEM_SS_BYTES);
  status = map_status(mlkem768_native_enc(ct, ss, ek));
  return status;
}

mlkem_status_t mlkem_decaps(uint8_t ss[MLKEM_SS_BYTES], const uint8_t ct[MLKEM_CT_BYTES],
                            const uint8_t dk[MLKEM_DK_BYTES])
{
  mlkem_status_t status;

  memset(ss, 0, MLKEM_SS_BYTES);
  status = map_status(mlkem768_native_dec(ss, ct, dk));
  return status;
}
