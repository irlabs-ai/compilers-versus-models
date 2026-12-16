#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

extern double bench_scalbn(double x, int n);
struct record { uint64_t x; int32_t n; uint32_t flags; };

static void set_csr(uint32_t csr) { __asm__ volatile("ldmxcsr %0" : : "m"(csr) : "memory"); }
static uint32_t get_csr(void) { uint32_t csr; __asm__ volatile("stmxcsr %0" : "=m"(csr) : : "memory"); return csr; }
static uint64_t compute(struct record r) {
    double x, result; uint64_t bits;
    memcpy(&x, &r.x, 8);
    result = bench_scalbn(x, r.n);
    memcpy(&bits, &result, 8);
    return bits;
}
int main(void) {
    uint32_t h[3];
    if (fread(h, sizeof(h), 1, stdin) != 1 || h[0] > 1 || !h[1] || h[1] > 100000 || !h[2] || h[2]>100000) return 2;
    struct record *r = malloc(sizeof(*r)*h[1]);
    if (!r || fread(r, sizeof(*r), h[1], stdin) != h[1] || getchar()!=EOF) return 2;
    set_csr(0x1f80);
    if (!h[0]) {
        for (uint32_t i=0; i<h[1]; ++i) {
            set_csr(0x1f80u | (r[i].flags & 0x3d));
            uint64_t bits=compute(r[i]);
            uint32_t state=get_csr() & 0xfffdu; /* ignore only x86-specific denormal-operand status */
            if (fwrite(&bits,8,1,stdout)!=1 || fwrite(&state,4,1,stdout)!=1) return 3;
        }
    } else {
        uint64_t sum=0;
        for (uint32_t k=0; k<h[2]; k++)
            for (uint32_t i=0; i<h[1]; i++) sum += compute(r[i])*(2u*i+1u);
        if (fwrite(&sum,8,1,stdout)!=1) return 3;
    }
    free(r);
    return 0;
}
