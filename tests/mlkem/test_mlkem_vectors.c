/* ML-KEM as configured for the firmware, in portable C, against the requests on standard input. Prints 1 (as expected)
 * or 0 for each. Started by tools/mlkem_vectors.py. */
#include <stdio.h>

#include "mlkem_check.h"
#include "mlkem_native.h"

int main(void)
{
    static const mlkem_backend_t BACKEND = {
        "portable", mlkem_keypair, mlkem_encaps, mlkem_decaps, mlkem768_native_keypair_derand,
        mlkem768_native_enc_derand, mlkem768_native_dec, mlkem768_native_check_pk, mlkem768_native_check_sk};
    static mlkem_work_t work;
    static uint8_t payload[MLKEM_CHECK_MAX_BYTES];

    for (int op = getchar(); op != EOF; op = getchar()) {
        uint32_t len = mlkem_check_bytes((uint8_t)op);

        if (len == 0U || len > sizeof payload || fread(payload, 1, len, stdin) != len) {
            return 1;
        }
        (void)putchar(mlkem_check(&BACKEND, &work, (uint8_t)op, payload) ? '1' : '0');
        (void)fflush(stdout); /* The other side waits for each answer */
    }
    return 0;
}
