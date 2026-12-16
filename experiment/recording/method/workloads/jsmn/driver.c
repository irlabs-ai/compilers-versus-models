#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#define JSMN_HEADER
#define JSMN_STRICT
#define JSMN_PARENT_LINKS
#include "upstream/jsmn.h"

/* Input and output use little-endian 32-bit words on the benchmark platform. */
enum mode { TOKENS, COUNT, ERROR_CODE, RESUME };

int main(void) {
    uint32_t h[6];
    size_t got;
    while ((got = fread(h, 1, sizeof h, stdin)) != 0) {
        const uint32_t len = h[0], cap = h[1], mode = h[2], prefix = h[3], initial_cap = h[4], repeats = h[5];
        if (got != sizeof h || len > (1u << 20) || cap > 65536 || mode > RESUME ||
            prefix > len || initial_cap > cap || !repeats || repeats > (1u << 20)) return 2;
        char *text = malloc(len ? len : 1u);
        jsmntok_t *tokens = calloc(cap ? cap : 1u, sizeof *tokens);
        if (!text || !tokens || fread(text, 1, len, stdin) != len) return 2;
        jsmn_parser parser;
        int result = 0, partial = 0;
        uint32_t sum = 0;
        for (uint32_t n = 0; n < repeats; ++n) {
            parser = (jsmn_parser){0, 0, -1};
            if (mode == RESUME)
                partial = jsmn_parse(&parser, text, prefix, tokens, initial_cap);
            if (parser.pos > len || parser.toknext > cap || parser.toksuper < -1 || parser.toksuper >= (int)cap) return 3;
            result = jsmn_parse(&parser, text, len, mode == COUNT ? NULL : tokens, cap);
            sum += (uint32_t) result;
        }
        int32_t output[] = {result, partial};
        if (fwrite(output, sizeof output, 1, stdout) != 1 || fwrite(&sum, sizeof sum, 1, stdout) != 1) return 4;
        if (mode != ERROR_CODE) {
            uint32_t state[] = {parser.pos, parser.toknext, (uint32_t)parser.toksuper};
            if (parser.toknext > cap || fwrite(state, sizeof state, 1, stdout) != 1) return 3;
            if (mode != COUNT) {
                if (result < 0 || result > (int)cap || (unsigned)result != parser.toknext) return 3;
                if (fwrite(tokens, sizeof *tokens, parser.toknext, stdout) != parser.toknext) return 4;
            }
        }
        if (repeats == 1 && fwrite(text, 1, len, stdout) != len) return 4;
        free(tokens);
        free(text);
    }
    return ferror(stdin) || fflush(stdout) != 0;
}
