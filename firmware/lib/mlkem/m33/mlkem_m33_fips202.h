/* mlkem-native's FIPS 202 backend for the Cortex-M33: glue around XKCP's ARMv7-M assembly, unmodified in
 * third_party/xkcp. Selected with MLK_CONFIG_FIPS202_BACKEND_FILE; the library includes it.
 *
 * XKCP keeps the state bit-interleaved. For the fourfold hashing, which is most of ML-KEM, the library lets a backend
 * convert while it reads and writes the state. For a single hash it does not, so each permutation converts there.
 *
 * No branch and no address depends on the state or the data, only on lengths. */
#ifndef MLKEM_M33_FIPS202_H
#define MLKEM_M33_FIPS202_H

#define MLK_FIPS202_BACKEND_NAME CORTEX_M33_XKCP

#define MLK_USE_NATIVE_FIPS202_X1
#define MLK_USE_NATIVE_FIPS202_X4
#define MLK_USE_NATIVE_FIPS202_X4_XOR_BYTES
#define MLK_USE_NATIVE_FIPS202_X4_EXTRACT_BYTES

#if !defined(__ASSEMBLER__)
#include <stdint.h>

#include "src/fips202/native/api.h"

#define MLKEM_M33_LANES       25U
#define MLKEM_M33_STATE_BYTES 200U

/* third_party/xkcp */
void KeccakP1600_Permute_24rounds(void *state);
void KeccakP1600_AddBytes(void *state, const unsigned char *data, unsigned int offset, unsigned int length);
void KeccakP1600_OverwriteBytes(void *state, const unsigned char *data, unsigned int offset, unsigned int length);
void KeccakP1600_ExtractBytes(const void *state, unsigned char *data, unsigned int offset, unsigned int length);

/* The conversions work lane by lane and in place: a lane is read completely before it is written. */
MLK_MUST_CHECK_RETURN_VALUE
static MLK_INLINE int mlk_keccak_f1600_x1_native(uint64_t *state)
{
  KeccakP1600_OverwriteBytes(state, (const unsigned char *)state, 0, MLKEM_M33_STATE_BYTES);
  KeccakP1600_Permute_24rounds(state);
  KeccakP1600_ExtractBytes(state, (unsigned char *)state, 0, MLKEM_M33_STATE_BYTES);
  return MLK_NATIVE_FUNC_SUCCESS;
}

MLK_MUST_CHECK_RETURN_VALUE
static MLK_INLINE int mlk_keccak_f1600_x4_native(uint64_t *state)
{
  unsigned i;

  for (i = 0; i < 4; i++)
  {
    KeccakP1600_Permute_24rounds(state + i * MLKEM_M33_LANES);
  }
  return MLK_NATIVE_FUNC_SUCCESS;
}

MLK_MUST_CHECK_RETURN_VALUE
static MLK_INLINE int mlk_keccakf1600_xor_bytes_x4_native(
    uint64_t *state, const unsigned char *data0, const unsigned char *data1, const unsigned char *data2,
    const unsigned char *data3, unsigned offset, unsigned length)
{
  KeccakP1600_AddBytes(state, data0, offset, length);
  KeccakP1600_AddBytes(state + MLKEM_M33_LANES, data1, offset, length);
  KeccakP1600_AddBytes(state + 2 * MLKEM_M33_LANES, data2, offset, length);
  KeccakP1600_AddBytes(state + 3 * MLKEM_M33_LANES, data3, offset, length);
  return MLK_NATIVE_FUNC_SUCCESS;
}

MLK_MUST_CHECK_RETURN_VALUE
static MLK_INLINE int mlk_keccakf1600_extract_bytes_x4_native(
    uint64_t *state, unsigned char *data0, unsigned char *data1, unsigned char *data2, unsigned char *data3,
    unsigned offset, unsigned length)
{
  KeccakP1600_ExtractBytes(state, data0, offset, length);
  KeccakP1600_ExtractBytes(state + MLKEM_M33_LANES, data1, offset, length);
  KeccakP1600_ExtractBytes(state + 2 * MLKEM_M33_LANES, data2, offset, length);
  KeccakP1600_ExtractBytes(state + 3 * MLKEM_M33_LANES, data3, offset, length);
  return MLK_NATIVE_FUNC_SUCCESS;
}

#endif /* !__ASSEMBLER__ */
#endif
