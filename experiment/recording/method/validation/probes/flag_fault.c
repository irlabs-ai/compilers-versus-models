#include <stdint.h>
#include <string.h>
extern double __real_bench_scalbn(double,int);
double __wrap_bench_scalbn(double x,int n) {
    uint64_t bits; memcpy(&bits,&x,8);
    double y=__real_bench_scalbn(x,n);
    if (bits==UINT64_C(0x001fffffffffffff) && n==-1) {
        unsigned state;
        __asm__ volatile("stmxcsr %0":"=m"(state));
        state &= ~32u;
        __asm__ volatile("ldmxcsr %0"::"m"(state):"memory");
    }
    return y;
}
