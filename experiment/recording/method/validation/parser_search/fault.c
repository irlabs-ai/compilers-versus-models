/* Planted incremental-API defects. Link only to the original, for comparator controls. */
#define JSMN_HEADER
#define JSMN_STRICT
#define JSMN_PARENT_LINKS
#include "jsmn.h"
int __real_jsmn_parse(jsmn_parser *, const char *, size_t, jsmntok_t *, unsigned);
int __wrap_jsmn_parse(jsmn_parser *p, const char *s, size_t len, jsmntok_t *t, unsigned cap) {
    int result=__real_jsmn_parse(p,s,len,t,cap);
#if DEFECT == 1
    if (t && result==JSMN_ERROR_PART && p->pos) --p->pos;
#elif DEFECT == 2
    if (t && p->toknext<cap) t[p->toknext].parent=12345;
#endif
    return result;
}
