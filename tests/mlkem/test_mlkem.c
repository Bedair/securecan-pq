/*
 * Tests of the mlkem wrapper, using the library in its firmware configuration.
 * Expected values are mlkem-native's own ML-KEM-768 vectors. Values are only compared,
 * never printed.
 */
#include <stdbool.h>
#include <stdio.h>
#include <string.h>

#include "mlkem.h"
#include "test_only_rng.h"

#define MLK_CONFIG_PARAMETER_SET 768
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-const-variable"
#pragma GCC diagnostic ignored "-Wunused-variable"
#include "test_vectors/expected_test_vectors.h"
#pragma GCC diagnostic pop

static int failures;

static void check(bool ok, const char *what)
{
  printf("%s  %s\n", ok ? "pass" : "FAIL", what);
  if (!ok)
  {
    failures++;
  }
}

static bool all_zero(const uint8_t *buf, size_t n)
{
  uint8_t acc = 0;
  for (size_t i = 0; i < n; i++)
  {
    acc |= buf[i];
  }
  return acc == 0;
}

static void test_encaps_vector(void)
{
  uint8_t ct[MLKEM_CT_BYTES];
  uint8_t ss[MLKEM_SS_BYTES];

  /* After a reset the first 32 bytes of the stream are the vector's m. */
  test_only_rng_reset();
  check(mlkem_encaps(ct, ss, test_vector_pk) == MLKEM_OK, "encaps: returns OK");
  check(memcmp(ct, test_vector_ct, sizeof ct) == 0, "encaps: ciphertext matches vector");
  check(memcmp(ss, test_vector_ss, sizeof ss) == 0, "encaps: shared secret matches vector");
}

static void test_decaps_vector(void)
{
  uint8_t ss[MLKEM_SS_BYTES];

  check(mlkem_decaps(ss, test_vector_ct, test_vector_sk) == MLKEM_OK, "decaps: returns OK");
  check(memcmp(ss, test_vector_ss, sizeof ss) == 0, "decaps: shared secret matches vector");
}

static void test_fresh_randomness(void)
{
  uint8_t ct1[MLKEM_CT_BYTES], ct2[MLKEM_CT_BYTES];
  uint8_t ss1[MLKEM_SS_BYTES], ss2[MLKEM_SS_BYTES], ss[MLKEM_SS_BYTES];

  test_only_rng_reset();
  bool ok = mlkem_encaps(ct1, ss1, test_vector_pk) == MLKEM_OK &&
            mlkem_encaps(ct2, ss2, test_vector_pk) == MLKEM_OK;
  check(ok && memcmp(ct1, ct2, sizeof ct1) != 0 && memcmp(ss1, ss2, sizeof ss1) != 0,
        "encaps: two calls give different results");
  check(mlkem_decaps(ss, ct2, test_vector_sk) == MLKEM_OK && memcmp(ss, ss2, sizeof ss) == 0,
        "round trip: decaps recovers the encaps secret");
}

static void test_modified_ciphertext(void)
{
  static const size_t positions[] = {0, MLKEM_CT_BYTES / 2, MLKEM_CT_BYTES - 1};
  uint8_t ct[MLKEM_CT_BYTES];
  uint8_t ss[MLKEM_SS_BYTES];
  bool ok = true;

  for (size_t i = 0; i < sizeof positions / sizeof positions[0]; i++)
  {
    memcpy(ct, test_vector_ct, sizeof ct);
    ct[positions[i]] ^= 1;
    ok = ok && mlkem_decaps(ss, ct, test_vector_sk) == MLKEM_OK &&
         memcmp(ss, test_vector_ss, sizeof ss) != 0 && !all_zero(ss, sizeof ss);
  }
  check(ok, "decaps: flipped ciphertext bit gives a different secret (implicit rejection)");
}

static void test_invalid_keys(void)
{
  uint8_t ek[MLKEM_EK_BYTES];
  uint8_t dk[MLKEM_DK_BYTES];
  uint8_t ct[MLKEM_CT_BYTES];
  uint8_t ss[MLKEM_SS_BYTES];

  /* First coefficient 0xFFF: not below q = 3329, so the modulus check must fail. */
  memcpy(ek, test_vector_pk, sizeof ek);
  ek[0] = 0xFF;
  ek[1] |= 0x0F;
  memset(ct, 0xA5, sizeof ct);
  memset(ss, 0xA5, sizeof ss);
  check(mlkem_encaps(ct, ss, ek) == MLKEM_ERR_KEY, "encaps: invalid key is rejected");
  check(all_zero(ct, sizeof ct) && all_zero(ss, sizeof ss), "encaps: outputs zero after key error");

  /* Damage the embedded encapsulation key (offset 384 * k): the hash check must fail. */
  memcpy(dk, test_vector_sk, sizeof dk);
  dk[384 * 3] ^= 1;
  memset(ss, 0xA5, sizeof ss);
  check(mlkem_decaps(ss, test_vector_ct, dk) == MLKEM_ERR_KEY, "decaps: damaged key is rejected");
  check(all_zero(ss, sizeof ss), "decaps: output zero after key error");
}

static void test_rng_failure(void)
{
  uint8_t ct[MLKEM_CT_BYTES];
  uint8_t ss[MLKEM_SS_BYTES];

  memset(ct, 0xA5, sizeof ct);
  memset(ss, 0xA5, sizeof ss);
  test_only_rng_set_failure(true);
  check(mlkem_encaps(ct, ss, test_vector_pk) == MLKEM_ERR_RNG, "encaps: RNG failure is reported");
  test_only_rng_set_failure(false);
  check(all_zero(ct, sizeof ct) && all_zero(ss, sizeof ss), "encaps: outputs zero after RNG failure");
}

int main(void)
{
  test_encaps_vector();
  test_decaps_vector();
  test_fresh_randomness();
  test_modified_ciphertext();
  test_invalid_keys();
  test_rng_failure();
  printf("%d failure(s)\n", failures);
  return failures == 0 ? 0 : 1;
}
