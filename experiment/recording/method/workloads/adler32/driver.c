#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include "upstream/zlib.h"

/* Little-endian record: seed, length, alignment offset, repetitions, null flag, payload. */
int main(void) {
    uint32_t h[5];
    size_t got;
    while ((got = fread(h, 1, sizeof h, stdin)) != 0) {
        uint32_t seed = h[0], len = h[1], off = h[2], reps = h[3], null = h[4];
        if (got != sizeof h || (seed & 65535u) >= 65521 || (seed >> 16) >= 65521 ||
            len > (2u << 20) || off > 63 || !reps || reps > (4u << 20) || null > 1 || (null && len)) return 2;
        size_t cap = (size_t)len + off;
        unsigned char *buf = malloc(cap ? cap : 1);
        if (!buf || fread(buf + off, 1, len, stdin) != len) return 2;
        const unsigned char *data = null ? NULL : buf + off;
        uint64_t result = 0, sum = 0;
        for (uint32_t n = 0; n < reps; ++n) {
            result = adler32_z(seed, data, len);
            sum += result;
        }
        if (fwrite(&result, sizeof result, 1, stdout) != 1 || fwrite(&sum, sizeof sum, 1, stdout) != 1) return 3;
        if (reps == 1 && fwrite(buf + off, 1, len, stdout) != len) return 3;
        free(buf);
    }
    return ferror(stdin) || fflush(stdout) != 0;
}
