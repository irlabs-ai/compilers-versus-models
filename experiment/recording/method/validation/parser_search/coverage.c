/* Only the independently built reference parser has trace-pc instrumentation. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
extern char __executable_start;
static uint8_t edges[256];
static uintptr_t previous;
void __sanitizer_cov_trace_pc(void) {
    uintptr_t pc=(uintptr_t)__builtin_return_address(0)-(uintptr_t)&__executable_start;
    uintptr_t edge=(pc*2654435761u ^ previous) % (8*sizeof edges);
    edges[edge/8] |= (uint8_t)(1u << (edge%8));
    previous=pc*37u;
}
extern size_t __real_fwrite(const void *,size_t,size_t,FILE *);
size_t __wrap_fwrite(const void *p,size_t size,size_t n,FILE *stream) {
    uint32_t value;
    if (stream==stdout && size==sizeof value && n==1) {
        memcpy(&value,p,sizeof value);
        if (value==UINT32_MAX) { /* End marker after each independent parser schedule. */
            if (__real_fwrite(edges,sizeof edges,1,stderr)!=1) exit(5);
            memset(edges,0,sizeof edges); previous=0;
        }
    }
    return __real_fwrite(p,size,n,stream);
}
