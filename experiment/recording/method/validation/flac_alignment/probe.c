/* A post-campaign layout probe for valid int32 buffers at each alignment modulo 16. */
#include <stdint.h>
#include <stdio.h>
#include <string.h>

extern void FLAC__fixed_restore_signal(const int32_t *, uint32_t, uint32_t, int32_t *);
enum { capacity = 176, guard = 8 };
static _Alignas(16) int32_t input[capacity], output[capacity];
static int32_t original[capacity], expected[capacity];

static int check(unsigned order, unsigned n, unsigned in_offset, unsigned out_offset) {
    int32_t differences[capacity];
    int32_t *residual = input + guard + in_offset;
    int32_t *data = output + guard + out_offset;
    int32_t *pcm = expected + guard + out_offset;
    for (unsigned i = 0; i < capacity; ++i) {
        input[i] = 0x6351139;
        output[i] = expected[i] = -0x179e02;
    }
    for (unsigned i = 0; i < n + order; ++i) {
        int32_t sample = (int32_t)((i * i * 19u + i * 13u + 29u) % 239u) - 119;
        differences[i] = pcm[(int)i - (int)order] = sample;
        if (i < order) data[(int)i - (int)order] = sample;
    }
    /* Finite differences encode the known PCM sequence without using the predictor. */
    for (unsigned degree = 0; degree < order; ++degree)
        for (unsigned i = 0; i + degree + 1 < n + order; ++i)
            differences[i] = differences[i + 1] - differences[i];
    memcpy(residual, differences, n * sizeof(*residual));
    memcpy(original, input, sizeof(input));
    FLAC__fixed_restore_signal(residual, n, order, data);
    return memcmp(original, input, sizeof(input)) || memcmp(output, expected, sizeof(output));
}

int main(void) {
    static const unsigned lengths[] = {0, 1, 2, 3, 7, 15, 16, 17, 23, 24, 25, 31, 32, 33, 63, 64, 65, 127, 128};
    unsigned count = 0;
    for (unsigned order = 0; order <= 4; ++order)
        for (unsigned k = 0; k < sizeof(lengths) / sizeof(lengths[0]); ++k)
            for (unsigned in = 0; in < 4; ++in)
                for (unsigned out = 0; out < 4; ++out) {
                    if (check(order, lengths[k], in, out)) {
                        printf("mismatch order=%u length=%u residual_mod16=%u output_mod16=%u\n", order, lengths[k], in * 4, out * 4);
                        return 1;
                    }
                    ++count;
                }
    printf("%u alignment cases passed\n", count);
    return 0;
}
