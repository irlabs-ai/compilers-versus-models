"""Each pair in the unrolled loop repeats its first byte in the planted implementation."""
from pathlib import Path
import sys

WORKLOAD = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(WORKLOAD.parents[1] / 'harness'))
from source_mutation import main

if __name__ == '__main__':
    main(WORKLOAD, 'skip_last_byte_of_each_pair', 'upstream/adler32.c',
         'DO1(buf,i); DO1(buf,i+1);', 'DO1(buf,i); DO1(buf,i);')
