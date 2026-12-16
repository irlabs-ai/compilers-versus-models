/* Each of 32 shards checks every color in one part of a permutation of uint32_t.
 * Outputs report the first discrepancy and the parent checks each shard's identity and count. */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
extern void VP8LAddGreenToBlueAndRed_C(const uint32_t *, int, uint32_t *);
#define WIDTH 4096u
#define SHARDS 32u
static uint32_t source[WIDTH+8], destination[WIDTH+8];
static uint32_t color(uint32_t i) { return i*UINT32_C(0x9e3779b1)+UINT32_C(0x243f6a88); }
static uint32_t inverse_green(uint32_t p) {
    uint8_t b=p, g=p>>8, r=p>>16;
    return (p & UINT32_C(0xff00ff00)) | ((uint32_t)(uint8_t)(r+g)<<16) | (uint8_t)(b+g);
}
int main(void) {
    uint32_t request[3];
    const uint64_t shard_size=(UINT64_C(1)<<32)/SHARDS;
    if (fread(request,sizeof request,1,stdin)!=1 || getchar()!=EOF || request[0]>=SHARDS ||
        request[1]>1 || !request[2] || request[2]>shard_size/WIDTH) return 2;
    const uint64_t count=(uint64_t)request[2]*WIDTH, begin=request[0]*shard_size;
    for (uint64_t base=begin; base<begin+count; base+=WIDTH) {
        unsigned off=(unsigned)(base/WIDTH)%4+1;
        uint32_t *src=source+off, *dst=request[1]?src:destination+off;
        src[-1]=dst[-1]=0x34210987; src[WIDTH]=dst[WIDTH]=0x12345678;
        for (uint32_t i=0;i<WIDTH;i++) src[i]=color((uint32_t)(base+i));
        VP8LAddGreenToBlueAndRed_C(src,WIDTH,dst);
        if(src[-1]!=0x34210987||dst[-1]!=0x34210987||src[WIDTH]!=0x12345678||dst[WIDTH]!=0x12345678) return 3;
        for (uint32_t i=0;i<WIDTH;i++) {
            uint32_t input=color((uint32_t)(base+i)), gold=inverse_green(input);
            if(dst[i]!=gold || (!request[1] && src[i]!=input)) {
                uint32_t witness[]={request[0],request[1],(uint32_t)(base+i),input,gold,dst[i],src[i]};
                fwrite(witness,sizeof witness,1,stdout); return 4;
            }
        }
    }
    if(fwrite(request,sizeof request,1,stdout)!=1||fwrite(&count,8,1,stdout)!=1) return 5;
    return fflush(stdout)!=0;
}
