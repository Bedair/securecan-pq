/* Makes the nodes' static key pairs:  keygen <directory> mlkem|x25519
 *
 * mlkem writes node_a_dk.bin, node_a_ek.bin, node_b_dk.bin and node_b_ek.bin (ML-KEM-768);
 * x25519 writes node_a_xs.bin, node_a_xp.bin, node_b_xs.bin and node_b_xp.bin (private, public).
 * Never overwrites a file and never prints key bytes. Random numbers come from the operating system. */
#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <sys/random.h>
#include <unistd.h>

#include "mlkem.h"
#include "mlkem_native.h"
#include "secmem.h"
#include "x25519.h"

int randombytes(uint8_t *buf, size_t n)
{
    while (n > 0) {
        ssize_t got = getrandom(buf, n, 0);
        if (got < 0 && errno == EINTR) {
            continue;
        }
        if (got <= 0) {
            return -1;
        }
        buf += got;
        n -= (size_t)got;
    }
    return 0;
}

static bool write_file(const char *dir, char node, const char *kind, const uint8_t *data, size_t len)
{
    char path[4096];
    int fd;
    bool ok;

    if (snprintf(path, sizeof path, "%s/node_%c_%s.bin", dir, node, kind) >= (int)sizeof path) {
        return false;
    }
    fd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (fd < 0) {
        fprintf(stderr, "%s: %s\n", path, strerror(errno));
        return false;
    }
    ok = write(fd, data, len) == (ssize_t)len;
    return close(fd) == 0 && ok;
}

static bool make_mlkem_pair(const char *dir, char node)
{
    uint8_t ek[MLKEM_EK_BYTES];
    uint8_t dk[MLKEM_DK_BYTES];
    uint8_t ct[MLKEM_CT_BYTES];
    uint8_t ss[2][MLKEM_SS_BYTES];
    /* Written only if the pair works. */
    bool ok = mlkem768_native_keypair(ek, dk) == 0 && mlkem_encaps(ct, ss[0], ek) == MLKEM_OK &&
              mlkem_decaps(ss[1], ct, dk) == MLKEM_OK && secmem_equal(ss[0], ss[1], sizeof ss[0]) &&
              write_file(dir, node, "dk", dk, sizeof dk) &&
              write_file(dir, node, "ek", ek, sizeof ek);

    secmem_zero(dk, sizeof dk);
    secmem_zero(ss, sizeof ss);
    return ok;
}

static bool make_x25519_pairs(const char *dir)
{
    uint8_t secret[2][X25519_BYTES];
    uint8_t public_key[2][X25519_BYTES];
    uint8_t shared[2][X25519_BYTES];
    /* Written only if both pairs work with each other. */
    bool ok = x25519_keypair(secret[0], public_key[0]) && x25519_keypair(secret[1], public_key[1]) &&
              x25519_shared(shared[0], secret[0], public_key[1]) &&
              x25519_shared(shared[1], secret[1], public_key[0]) &&
              secmem_equal(shared[0], shared[1], X25519_BYTES);

    for (int n = 0; ok && n < 2; n++) {
        ok = write_file(dir, (char)('a' + n), "xs", secret[n], X25519_BYTES) &&
             write_file(dir, (char)('a' + n), "xp", public_key[n], X25519_BYTES);
    }
    secmem_zero(secret, sizeof secret);
    secmem_zero(shared, sizeof shared);
    return ok;
}

int main(int argc, char **argv)
{
    bool ok = false;

    if (argc == 3 && strcmp(argv[2], "mlkem") == 0) {
        ok = make_mlkem_pair(argv[1], 'a') && make_mlkem_pair(argv[1], 'b');
    } else if (argc == 3 && strcmp(argv[2], "x25519") == 0) {
        ok = make_x25519_pairs(argv[1]);
    }
    if (!ok) {
        fprintf(stderr, "keygen failed (usage: keygen <directory> mlkem|x25519)\n");
    }
    return ok ? 0 : 1;
}
