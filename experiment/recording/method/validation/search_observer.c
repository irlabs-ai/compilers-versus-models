/* The timed driver reports ranks. This probe also observes the const input after each call. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

extern int32_t binarySearch(const uint16_t *, int32_t, uint16_t);

int main(void) {
    uint32_t h[3];
    size_t got;
    while ((got = fread(h, 1, sizeof h, stdin)) != 0) {
        if (got != sizeof h || h[0] > 65536 || h[1] > 65536 || h[2] != 1) return 2;
        size_t bytes = h[0] * sizeof(uint16_t);
        uint16_t *table = malloc(bytes ? bytes : 1);
        uint16_t *before = malloc(bytes ? bytes : 1);
        if (!table || !before || fread(table, 1, bytes, stdin) != bytes) return 2;
        memcpy(before, table, bytes);
        for (uint32_t j = 0; j < h[1]; ++j) {
            uint16_t key;
            if (fread(&key, sizeof key, 1, stdin) != 1) return 2;
            int32_t answer = binarySearch(table, h[0], key);
            if (memcmp(before, table, bytes)) return 3;
            if (fwrite(&answer, sizeof answer, 1, stdout) != 1) return 2;
        }
        free(before);
        free(table);
    }
    return ferror(stdin) || fflush(stdout) != 0;
}
