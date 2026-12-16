/* Test each documented early return before touching any stack or graph storage. */
#include "cs.h"
#include <stdio.h>

int main(void) {
    csi col[] = {0, 0}, adj[] = {0}, xi = 23, pstack = 47;
    cs graph = {1, 1, 1, col, adj, NULL, -1};
    cs *g = &graph;
    csi *nodes = &xi, *stack = &pstack;
    switch (getchar()) {
    case 'g': g = NULL; break;
    case 't': graph.nz = 0; break;
    case 'x': nodes = NULL; break;
    case 's': stack = NULL; break;
    default: return 2;
    }
    csi result = cs_dfs(0, g, 1, nodes, stack, NULL);
    printf("%ld %ld %ld %ld %ld %ld %ld\n", (long)result, (long)xi,
           (long)pstack, (long)col[0], (long)col[1], (long)adj[0], (long)graph.nz);
    return ferror(stdout) != 0;
}
