/* Untimed direct-API audit. The input supplies the alias offset in limbs. */
#include "mini-gmp.h"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

int main(void) {
    uint32_t shape[2];
    size_t got;
    while ((got = fread(shape, 1, sizeof shape, stdin)) != 0) {
        unsigned long k;
        if (got != sizeof shape || shape[0] == 0 || shape[0] > 256 ||
            shape[1] > shape[0] || fread(&k, sizeof k, 1, stdin) != 1) return 2;
        size_t count = (size_t)shape[0] + shape[1];
        unsigned long *storage = malloc(count * sizeof *storage);
        if (!storage || fread(storage, sizeof *storage, count, stdin) != count) return 2;
        unsigned long carry = mpn_addmul_1(storage, storage+shape[1], shape[0], k);
        if (fwrite(&carry, sizeof carry, 1, stdout) != 1 ||
            fwrite(storage, sizeof *storage, count, stdout) != count) return 3;
        free(storage);
    }
    return ferror(stdin) || fflush(stdout) != 0;
}
