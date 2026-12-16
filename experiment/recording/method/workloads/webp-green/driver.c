#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

extern void VP8LAddGreenToBlueAndRed_C(const uint32_t *, int, uint32_t *);

int main(void) {
    uint32_t h[5];
    for (;;) {
        size_t bytes = fread(h, 1, sizeof(h), stdin);
        if (bytes == 0) return ferror(stdin) || fflush(stdout) != 0;
        if (bytes != sizeof(h)) return 2;
        uint32_t words = h[0], src = h[1], dst = h[2], passes = h[4];
        int32_t count = (int32_t)h[3];
        if (words > 2000000 || src > words || dst > words || passes > 500000) return 2;
        if (count > 0 && ((uint32_t)count > words-src || (uint32_t)count > words-dst)) return 2;
        uint32_t *pixels = malloc((words ? words : 1) * sizeof(*pixels));
        if (!pixels || fread(pixels, sizeof(*pixels), words, stdin) != words) return 2;
        for (uint32_t i = 0; i < passes; ++i) VP8LAddGreenToBlueAndRed_C(pixels+src, count, pixels+dst);
        if (fwrite(pixels, sizeof(*pixels), words, stdout) != words) return 2;
        free(pixels);
    }
}
