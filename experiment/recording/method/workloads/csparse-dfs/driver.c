/* Ordered graph traversal. All serialized integers are little-endian on the benchmark ISA. */
#include "upstream/cs.h"
#include <stdint.h>
#include <string.h>

static csi *read_array(size_t n, uint32_t bound, int minus_one) {
    csi *out = calloc(n ? n : 1, sizeof *out);
    if (!out) exit(2);
    for (size_t i=0; i<n; i++) {
        uint32_t v;
        if (fread(&v, sizeof v, 1, stdin)!=1) exit(2);
        if (minus_one && v==UINT32_MAX) out[i]=-1;
        else if (v<=bound) out[i]=v;
        else exit(2);
    }
    return out;
}

int main(void) {
    uint32_t h[5]; size_t got;
    while ((got=fread(h,1,sizeof h,stdin))!=0) {
        uint32_t n=h[0], edges=h[1], roots=h[2], map=h[3], reps=h[4];
        if (got!=sizeof h || !n || n>100000 || edges>2000000 || roots>n || map>1 || !reps || reps>10000) return 2;
        csi *base=read_array((size_t)n+1,edges,0), *adj=read_array(edges,n-1,0);
        csi *order=read_array(roots,n-1,0), *pinv=map?read_array(n,n-1,1):NULL;
        if (base[0]!=0 || base[n]!=edges) return 2;
        for (size_t i=1;i<=n;i++) if (base[i]<base[i-1]) return 2;
        csi *col=malloc(((size_t)n+1)*sizeof *col), *xi=calloc(n,sizeof *xi), *scratch=calloc(n,sizeof *scratch);
        if (!col || !xi || !scratch) return 2;
        cs graph={(csi)edges,n,n,col,adj,NULL,-1}; csi top=n;
        uint64_t counts=0;
        for (uint32_t rep=0;rep<reps;rep++) {
            memcpy(col,base,((size_t)n+1)*sizeof *col);top=n;
            for (uint32_t k=0;k<roots;k++) if (col[order[k]]>=0) {
                top=cs_dfs(order[k],&graph,top,xi,scratch,pinv);
                if (top<0 || top>n) return 3;
            }
            counts+=(uint64_t)(n-top);
        }
        if (fwrite(&top,8,1,stdout)!=1 || fwrite(&counts,8,1,stdout)!=1 ||
            fwrite(xi+top,sizeof *xi,n-top,stdout)!=(size_t)(n-top) || fwrite(col,sizeof *col,n+1,stdout)!=n+1) return 4;
        free(base);free(adj);free(order);free(pinv);free(col);free(xi);free(scratch);
    }
    return ferror(stdin) || fflush(stdout)!=0;
}
