/* Feed the bzip2 stage cyclically sorted, run-length-coded blocks. The temporary
 * rotation index is also its output buffer, as it is in the upstream encoder. */
#include "upstream/bzlib_private.h"
#include <stddef.h>
#include <stdint.h>

void generateMTFValues(EState *s);

_Static_assert(offsetof(EState, ptr) == 56 && offsetof(EState, block) == 64 &&
               offsetof(EState, mtfv) == 72 && offsetof(EState, nblock) == 108 &&
               offsetof(EState, nInUse) == 124 && offsetof(EState, inUse) == 128 &&
               offsetof(EState, unseqToSeq) == 384 && offsetof(EState, nMTF) == 668 &&
               offsetof(EState, mtfFreq) == 672, "EState layout must match the model ABI");

static int write_bytes(const void *data, size_t size) {
    return fwrite(data, 1, size, stdout) == size;
}

static int process(uint32_t n, uint32_t repeats) {
    EState initial, state;
    memset(&initial, 0, sizeof initial);
    size_t bytes = (size_t)n * sizeof(UInt32);
    UChar *block = malloc(n);
    UInt32 *sorted = malloc(bytes), *shared = malloc(bytes);
    if (!block || !sorted || !shared) return 2;
    if (fread(block, 1, n, stdin) != n || fread(sorted, 1, bytes, stdin) != bytes) return 2;
    for (uint32_t i = 0; i < n; i++) {
        if (sorted[i] >= n) return 2;
        initial.inUse[block[i]] = True;
    }
    initial.nblock = (Int32)n;
    initial.ptr = initial.arr1 = shared;
    initial.mtfv = (UInt16 *)shared;
    initial.block = block;
    memset(initial.unseqToSeq, 0xa5, sizeof initial.unseqToSeq);
    for (int i = 0; i < BZ_MAX_ALPHA_SIZE; i++) initial.mtfFreq[i] = -777;
    memcpy(&state, &initial, sizeof state);
    uint64_t total = 0;
    for (uint32_t i = 0; i < repeats; i++) {
        memcpy(shared, sorted, bytes);
        generateMTFValues(&state);
        if (state.nMTF < 1 || state.nMTF > (Int32)n + 1 || state.nInUse < 1 || state.nInUse > 256) return 3;
        total += (uint32_t)state.nMTF;
    }
    if (!write_bytes(&state.nInUse, 4) || !write_bytes(&state.nMTF, 4) || !write_bytes(&total, 8) ||
        !write_bytes(state.unseqToSeq, sizeof state.unseqToSeq) || !write_bytes(state.mtfFreq, sizeof state.mtfFreq) ||
        !write_bytes(shared, bytes) || !write_bytes(block, n)) return 4;
    /* Every unrelated byte, including both pointer aliases, must survive. */
    initial.nInUse = state.nInUse;
    initial.nMTF = state.nMTF;
    memcpy(initial.unseqToSeq, state.unseqToSeq, sizeof initial.unseqToSeq);
    memcpy(initial.mtfFreq, state.mtfFreq, sizeof initial.mtfFreq);
    if (memcmp(&state, &initial, sizeof state) != 0) return 5;
    free(shared);
    free(sorted);
    free(block);
    return 0;
}

int main(void) {
    uint32_t header[2];
    size_t got;
    while ((got = fread(header, 1, sizeof header, stdin)) != 0) {
        if (got != sizeof header || !header[0] || header[0] > 900000 || !header[1] || header[1] > 100000) return 2;
        int status = process(header[0], header[1]);
        if (status) return status;
    }
    return ferror(stdin) || fflush(stdout) != 0;
}
