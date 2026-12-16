#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
extern void FLAC__fixed_restore_signal(const int32_t *, uint32_t, uint32_t, int32_t *);
int main(void) {
    uint32_t h[3];
    if(fread(h,sizeof(h),1,stdin)!=1 || h[0]>1 || !h[1] || !h[2] || h[1]>10000 || h[2]>100000) return 2;
    uint64_t sum=0;
    for(uint32_t j=0;j<h[1];j++) {
        uint32_t p[2];
        if(fread(p,sizeof(p),1,stdin)!=1 || p[0]>4 || p[1]>65535) return 2;
        size_t order=p[0], n=p[1], bytes=(n+order)*sizeof(int32_t);
        int32_t warm[4], *buffer=malloc(bytes ? bytes : 4), *res=malloc(n ? n*4 : 4), *original=malloc(n ? n*4 : 4);
        if(!buffer || !res || !original || fread(warm,4,order,stdin)!=order || fread(res,4,n,stdin)!=n) return 2;
        memcpy(buffer,warm,order*4); memcpy(original,res,n*4);
        int32_t *data=buffer+order;
        for(uint32_t k=0;k<h[2];k++) {
            FLAC__fixed_restore_signal(res,p[1],p[0],data);
            if(h[0]) {
                /* Every restored sample contributes, independent of alignment or predictor order. */
                for(size_t i=0;i<n;i++) sum += (uint64_t)(uint32_t)data[i]*(2u*(uint32_t)i+1u);
            } else if(fwrite(data,4,n,stdout)!=n) return 3;
        }
        if(memcmp(warm,buffer,order*4) || memcmp(res,original,n*4)) return 4;
        free(buffer); free(res); free(original);
    }
    if(getchar()!=EOF) return 2;
    if(h[0] && fwrite(&sum,8,1,stdout)!=1) return 3;
    return 0;
}
