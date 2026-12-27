/* For mlkem_test, which links ML-KEM twice: the names of the portable one. Included before its sources and by the
 * program. The library's internal functions are static. */
#ifndef MLKEM_PORTABLE_NAMES_H
#define MLKEM_PORTABLE_NAMES_H

#define mlkem_keypair                 portable_keypair
#define mlkem_encaps                  portable_encaps
#define mlkem_decaps                  portable_decaps
#define mlkem768_native_keypair_derand portable_native_keypair_derand
#define mlkem768_native_keypair       portable_native_keypair
#define mlkem768_native_enc_derand    portable_native_enc_derand
#define mlkem768_native_enc           portable_native_enc
#define mlkem768_native_dec           portable_native_dec
#define mlkem768_native_check_pk      portable_native_check_pk
#define mlkem768_native_check_sk      portable_native_check_sk

#endif
