/* Reachable incremental parser states at the uint32 position boundary. Physical storage
   for the 4 GiB whitespace prefix is shared. The high and low pages are private. */
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>
#define JSMN_HEADER
#define JSMN_STRICT
#define JSMN_PARENT_LINKS
#include "jsmn.h"
#define W (1ULL << 32)
#define PAGE (1UL << 21)
int main(void) {
    unsigned char params[4];
    if (fread(params,1,4,stdin)!=4) return 2;
    unsigned full=params[0] & 128, kind=params[0] & 127, back=params[1], extra=params[2], mode=params[3];
    const char *cases[]={"\"\\u0123\"!", "\"\\uaAaA\"!", "\"a\"!", "0 !", "[]!", "{}!", "\":\"!", "\"\\n\"!", "\"abcdef\"!", "\"\\u0000"};
    if (kind>12 || back<1 || back>16 || extra>16 || mode>1) return 2;
    if (kind == 11) {
        const char *trials[] = {"0 :, ", "\"x\":,", "[0]:,", "[],\"x\":,", "{\"x\": []},", "0 ,:,,"};
        for (size_t i = 0; i < sizeof(trials)/sizeof(*trials); ++i) {
            jsmn_parser state = {0, 0, -1}; jsmntok_t slots[16] = {0};
            int result = jsmn_parse(&state, trials[i], strlen(trials[i]), slots, 16);
            fwrite(&result, sizeof result, 1, stdout); fwrite(&state, sizeof state, 1, stdout);
            fwrite(slots, sizeof slots, 1, stdout);
        }
        return ferror(stdout) != 0;
    }
    int fd=memfd_create("spaces",0);
    char *spaces=malloc(PAGE);
    if (fd<0 || !spaces) return 3;
    memset(spaces,' ',PAGE); if (write(fd,spaces,PAGE)!=PAGE) return 3;
    const size_t total=W+PAGE;
    char *doc=mmap(NULL,total,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
    if (doc==MAP_FAILED) return 3;
    for (size_t i=0;i<total;i+=PAGE) if (mmap(doc+i,PAGE,PROT_READ|PROT_WRITE,MAP_FIXED|MAP_PRIVATE,fd,0)!=doc+i) return 3;
    close(fd);
    /* A colon at document start is a no-op on a new parser. After a 32-bit
       wrap it selects the high-position scalar as the next container's parent. */
    const char *prefix = kind==12 ? ":[],0 " : "0000 \"X\" 0 0 0 0 ";
    unsigned cap = kind==12 ? 4 : 8;
    memcpy(doc, prefix, strlen(prefix));
    size_t start=W-back, len=W-1+extra;
    jsmn_parser parser={0,0,-1}; jsmntok_t t[8];
    for (unsigned i=0;i<8;i++) { t[i]=(jsmntok_t){JSMN_STRING,713,-27,111,2}; }
    /* Parse the nonspace prefix to construct the observable token state. A run of
       spaces advances only pos. Mode 10 checks this acceleration on the full prefix. */
    int rc=jsmn_parse(&parser,doc,(full || kind==10) ? start : strlen(prefix),mode ? NULL:t,cap);
    if (rc!=(kind==12 ? 2 : 6) || parser.pos!=((full || kind==10) ? start : strlen(prefix)) || parser.toksuper!=-1) return 4;
    parser.pos=start;
    if (kind!=10) {
        const char *suffix = kind==12 ? "\"a\"" : cases[kind];
        memcpy(doc+start,suffix,strlen(suffix));
        rc=jsmn_parse(&parser,doc,len,mode ? NULL:t,cap);
    }
    int32_t state[]={rc,(int32_t)parser.pos,(int32_t)parser.toknext,parser.toksuper};
    fwrite(state,sizeof state,1,stdout); fwrite(t,sizeof t,1,stdout);
    return ferror(stdout)!=0;
}
