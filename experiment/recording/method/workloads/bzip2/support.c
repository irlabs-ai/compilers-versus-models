/* bzip2 1.0.8, Copyright (C) 1996-2019 Julian R Seward. See upstream/LICENSE.
 * Benchmark extraction from upstream/compress.c: external linkage replaces static. */
#include "upstream/bzlib_private.h"

void makeMaps_e ( EState* s )
{
   Int32 i;
   s->nInUse = 0;
   for (i = 0; i < 256; i++)
      if (s->inUse[i]) {
         s->unseqToSeq[i] = s->nInUse;
         s->nInUse++;
      }
}
