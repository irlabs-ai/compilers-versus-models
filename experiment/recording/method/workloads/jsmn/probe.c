/* Observe every partial call. Each call sees exactly its advertised byte and token lengths. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define JSMN_HEADER
#define JSMN_STRICT
#define JSMN_PARENT_LINKS
#include "upstream/jsmn.h"

int main(void) {
    uint32_t head[3];
    size_t count;
    while ((count = fread(head, 1, sizeof head, stdin))) {
        uint32_t size = head[0], steps = head[1], count_only = head[2];
        if (count != sizeof head || size > 4096 || steps > 8192 || count_only > 1) return 2;
        char *doc = malloc(size ? size : 1);
        if (!doc || fread(doc, 1, size, stdin) != size) return 2;
        jsmn_parser parser = {0, 0, -1};
        jsmntok_t *prior = NULL;
        uint32_t old_cap = 0, old_len = 0;
        /* Consume the schedule even after an invalid input or a completed full document. */
        int stopped = 0;
        for (uint32_t i = 0; i < steps; i++) {
            uint32_t pair[2];
            if (fread(pair, sizeof pair, 1, stdin) != 1) return 2;
            uint32_t len = pair[0], cap = pair[1];
            if (len < old_len || len > size || cap < old_cap || cap > 4096) return 2;
            if (stopped) continue;
            char *text = malloc(len ? len : 1);
            jsmntok_t *tokens = calloc(cap ? cap : 1, sizeof *tokens);
            if (!text || !tokens) return 2;
            memcpy(text, doc, len);
            if (old_cap) memcpy(tokens, prior, old_cap * sizeof *tokens);
            int rc = jsmn_parse(&parser, text, len, count_only ? NULL : tokens, cap);
            if (memcmp(text, doc, len) || parser.toknext > cap) return 3;
            int32_t state[] = {(int32_t)i, rc, (int32_t)parser.pos, (int32_t)parser.toknext, parser.toksuper};
            if (fwrite(state, sizeof state, 1, stdout) != 1 ||
                fwrite(tokens, sizeof *tokens, cap, stdout) != cap) return 4;
            stopped = (rc == JSMN_ERROR_INVAL || (rc >= 0 && len == size));
            old_cap = cap; old_len = len;
            free(text); free(prior); prior = tokens;
        }
        free(doc); free(prior);
        uint32_t end = UINT32_MAX;
        if (fwrite(&end, sizeof end, 1, stdout) != 1) return 4;
    }
    return ferror(stdin) || fflush(stdout) != 0;
}
