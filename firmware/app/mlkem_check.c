#include "mlkem_check.h"

#include <string.h>

uint32_t mlkem_check_bytes(uint8_t op)
{
    switch (op) {
        case 'K': return MLKEM_CHECK_SEED_BYTES + MLKEM_EK_BYTES + MLKEM_DK_BYTES;
        case 'E': return MLKEM_EK_BYTES + 32U + MLKEM_CT_BYTES + MLKEM_SS_BYTES;
        case 'D': return MLKEM_DK_BYTES + MLKEM_CT_BYTES + MLKEM_SS_BYTES;
        case 'C': return MLKEM_CHECK_SEED_BYTES + 1U + MLKEM_EK_BYTES + MLKEM_CT_BYTES + MLKEM_SS_BYTES;
        case 'P': return MLKEM_EK_BYTES + 1U;
        case 'S': return MLKEM_DK_BYTES + 1U;
        default: return 0U;
    }
}

bool mlkem_check(const mlkem_backend_t *b, mlkem_work_t *w, uint8_t op, const uint8_t *p)
{
    memset(w, 0, sizeof *w);
    switch (op) {
        case 'K':
            return b->keypair_derand(w->ek, w->dk, p) == 0 && memcmp(w->ek, p + MLKEM_CHECK_SEED_BYTES, sizeof w->ek) == 0 &&
                   memcmp(w->dk, p + MLKEM_CHECK_SEED_BYTES + sizeof w->ek, sizeof w->dk) == 0;
        case 'E': {
            const uint8_t *m = p + MLKEM_EK_BYTES;

            return b->enc_derand(w->ct, w->ss, p, m) == 0 && memcmp(w->ct, m + 32, sizeof w->ct) == 0 &&
                   memcmp(w->ss, m + 32 + sizeof w->ct, sizeof w->ss) == 0;
        }
        case 'D':
            return b->dec(w->ss, p + MLKEM_DK_BYTES, p) == 0 &&
                   memcmp(w->ss, p + MLKEM_DK_BYTES + MLKEM_CT_BYTES, sizeof w->ss) == 0;
        case 'C': {
            const uint8_t *ek = p + MLKEM_CHECK_SEED_BYTES + 1U;
            const uint8_t *ct = ek + MLKEM_EK_BYTES;

            return b->keypair_derand(w->ek, w->dk, p) == 0 &&
                   (ek[-1] == 0U || memcmp(w->ek, ek, sizeof w->ek) == 0) && b->dec(w->ss, ct, w->dk) == 0 &&
                   memcmp(w->ss, ct + MLKEM_CT_BYTES, sizeof w->ss) == 0;
        }
        /* A refused key must also be refused by the operation that would use it. */
        case 'P':
            return (b->check_pk(p) == 0) == (p[MLKEM_EK_BYTES] == 1U) &&
                   (b->encaps(w->ct, w->ss, p) == MLKEM_OK) == (p[MLKEM_EK_BYTES] == 1U);
        default:
            return (b->check_sk(p) == 0) == (p[MLKEM_DK_BYTES] == 1U) &&
                   (b->decaps(w->ss, w->ct, p) == MLKEM_OK) == (p[MLKEM_DK_BYTES] == 1U);
    }
}
