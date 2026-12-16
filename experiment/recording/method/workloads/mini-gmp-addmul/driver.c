/* Records select disjoint, identical, or forward-safe overlapping operands. */
#include "upstream/mini-gmp.h"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
_Static_assert(sizeof(mp_limb_t)==8,"requires 64-bit GMP limbs");

int main(void) {
    uint32_t h[3]; size_t got;
    while ((got=fread(h,1,sizeof h,stdin))!=0) {
        uint32_t n=h[0], overlap=h[1], reps=h[2]; mp_limb_t multiplier;
        if (got!=sizeof h || !n || n>100000 || overlap>2 || !reps || reps>100000 || fread(&multiplier,8,1,stdin)!=1) return 2;
        size_t offset=overlap==0?n:overlap==1?0:1, count=(size_t)n+offset;
        mp_limb_t *data=malloc(count*sizeof *data);
        if (!data || fread(data,sizeof *data,count,stdin)!=count) return 2;
        mp_limb_t carry=0, witness=0;
        for (uint32_t i=0;i<reps;i++) {
            carry=mpn_addmul_1(data,data+offset,n,multiplier);
            witness+=(mp_limb_t)(i+1)*carry;
        }
        if (fwrite(&carry,8,1,stdout)!=1 || fwrite(&witness,8,1,stdout)!=1 || fwrite(data,8,count,stdout)!=count) return 4;
        free(data);
    }
    return ferror(stdin) || fflush(stdout)!=0;
}
