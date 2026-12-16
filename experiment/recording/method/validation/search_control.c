/* Independent binary-lifting implementation and a planted absent-key error. */
#include <stdint.h>

int32_t binarySearch(const uint16_t *table, int32_t count, uint16_t key) {
    int32_t rank = 0;
    for (int32_t stride = 65536; stride; stride /= 2) {
        int32_t next = rank + stride;
        if (next <= count && table[next - 1] < key) rank = next;
    }
    if (rank < count && table[rank] == key) return rank;
#ifdef WRONG_INSERTION
    return -rank;
#else
    return -rank - 1;
#endif
}
