/* See PROVENANCE.md. Expose the whole parser, including its four private helpers,
   in the single eligible jsmn_parse listing even in the -O0 build. */
#include <stddef.h>
#define JSMN_STRICT
#define JSMN_PARENT_LINKS
#define static static inline __attribute__((always_inline))
#include "upstream/jsmn.h"
#undef static
