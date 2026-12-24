/* Makes one ML-KEM-768 key pair per node:  keygen <directory>
 *
 * Writes node_a_dk.bin, node_a_ek.bin, node_b_dk.bin and node_b_ek.bin. Never overwrites a file and
 * never prints key bytes. Random numbers come from the operating system. */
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

static bool make_pair(const char *dir, char node)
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

int main(int argc, char **argv)
{
    if (argc != 2 || !make_pair(argv[1], 'a') || !make_pair(argv[1], 'b')) {
        fprintf(stderr, "keygen failed (usage: keygen <directory>)\n");
        return 1;
    }
    return 0;
}
