/* Direct calls on premarked roots with initialized resume cursors, including missing mapped columns. */
#include "cs.h"
#include <stdint.h>
#include <stdio.h>
int main(void) {
    for (int n = 3; n <= 11; n += 8) for (int map = 0; map < 3; map++)
    for (int marked = 0; marked < 4; marked++) for (int cursor = 0; cursor < 3; cursor++) {
        csi p[12], edges[22], xi[11], stack[11], perm[11];
        for (int j = 0; j < n; j++) {
            p[j] = 2*j; edges[2*j] = (j+1)%n; edges[2*j+1] = j;
            xi[j] = 91; stack[j] = 0; perm[j] = map == 2 && j%3 == 0 ? -1 : n-1-j;
        }
        p[n] = 2*n;
        int root = 0, col = map ? perm[root] : root;
        if (marked & 1) p[root] = CS_FLIP(p[root]);
        if (marked & 2) p[1] = CS_FLIP(p[1]);
        stack[0] = col < 0 ? 0 : 2*col+cursor;
        cs matrix = {2*n,n,n,p,edges,NULL,-1};
        csi top = cs_dfs(root,&matrix,n,xi,stack,map ? perm : NULL);
        if (top < 0 || top > n) return 3;
        fwrite(&top,8,1,stdout); fwrite(xi+top,8,n-top,stdout); fwrite(p,8,n+1,stdout);
    }
    return ferror(stdout) != 0;
}
