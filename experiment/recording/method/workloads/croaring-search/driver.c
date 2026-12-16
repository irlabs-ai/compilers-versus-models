#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

extern int32_t binarySearch(const uint16_t *, int32_t, uint16_t);

int main(void) {
    uint32_t h[3];
    for (;;) {
        size_t bytes = fread(h, 1, sizeof(h), stdin);
        if (bytes == 0) return ferror(stdin) || fflush(stdout) != 0;
        if (bytes != sizeof(h) || h[0] > 65536 || h[1] > 65536 || h[2] > 2048) return 2;
        uint32_t n = h[0], q = h[1];
        uint16_t *table = malloc((n ? n : 1) * sizeof(*table));
        uint16_t *keys = malloc((q ? q : 1) * sizeof(*keys));
        int32_t *answers = malloc((q ? q : 1) * sizeof(*answers));
        if (!table || !keys || !answers) return 2;
        if (fread(table, sizeof(*table), n, stdin) != n || fread(keys, sizeof(*keys), q, stdin) != q) return 2;
        for (uint32_t pass = 0; pass < h[2]; ++pass) {
            for (uint32_t j = 0; j < q; ++j) answers[j] = binarySearch(table, (int32_t)n, keys[j]);
            if (fwrite(answers, sizeof(*answers), q, stdout) != q) return 2;
        }
        free(table);
        free(keys);
        free(answers);
    }
}
