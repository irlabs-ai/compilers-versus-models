#define _GNU_SOURCE
#include "cs.h"
#include <stdint.h>
#include <stdio.h>
#include <sys/mman.h>
/* The huge CSC column contains repeated edges to vertex zero. Roots and mappings
   visit only the small columns. The mmap has valid storage for every index. */
int main(void) {
    const csi k=((csi)1<<32)+17, n=8;
    csi *adj=mmap(NULL,(k+8)*sizeof(csi),PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS|MAP_NORESERVE,-1,0);
    if (adj==MAP_FAILED) return 3;
    for (int i=0;i<6;i++) { adj[i]=i%2; adj[k+i]=4+(i*3+1)%3; }
    for (int map=0;map<3;map++) for (int mark=0;mark<4;mark++) for (int side=0;side<2;side++) {
        csi p[]={0,2,4,6,k,k+2,k+4,k+6,k+6}, perm[]={1,0,2,3,5,6,4,7};
        csi root=side?4:0, xi[8]={0}, stack[8]={0};
        if (map==2) perm[root]=-1;
        csi col=map?perm[root]:root; stack[0]=col<0?0:p[col];
        if (mark&1) p[root]=CS_FLIP(p[root]);
        if (mark&2) p[root+1]=CS_FLIP(p[root+1]);
        cs g={k+6,n,n,p,adj,NULL,-1}; csi top=cs_dfs(root,&g,n,xi,stack,map?perm:NULL);
        if (top<0 || top>n) return 4;
        fwrite(&top,8,1,stdout);fwrite(xi+top,8,n-top,stdout);fwrite(p,8,n+1,stdout);
    }
    return ferror(stdout)!=0;
}
