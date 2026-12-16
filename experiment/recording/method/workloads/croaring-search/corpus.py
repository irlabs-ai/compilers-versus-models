"""Deterministic uint16 array queries with Python bisect's insertion-position oracle."""
import argparse
from array import array
from bisect import bisect_left
from pathlib import Path
import random
import struct
import sys


def packed(code, values):
    data = array(code, values)
    if sys.byteorder != 'little':
        data.byteswap()
    return data.tobytes()


def emit(out, name, records):
    with (out / (name + '.in')).open('wb') as src, (out / (name + '.out')).open('wb') as dst:
        for table, keys, passes in records:
            src.write(struct.pack('<III', len(table), len(keys), passes))
            src.write(packed('H', table))
            src.write(packed('H', keys))
            answers = []
            for key in keys:
                i = bisect_left(table, key)
                answers.append(i if i < len(table) and table[i] == key else -i-1)
            encoded = packed('i', answers)
            for _ in range(passes):
                dst.write(encoded)


def records(seed, kind):
    rng = random.Random(seed)
    boundary = [0, 1, 2, 32767, 32768, 65534, 65535]
    if kind == 'ordinary':
        for a in ([], [0], [65535], [1, 7, 9], boundary):
            yield a, sorted(set(boundary + [7, 8, 9])), 1
    elif kind in ('audit', 'memory', 'witness'):
        sizes = ([0, 1, 2, 3, 7, 8, 9, 31, 32, 33, 255, 256, 257, 4095, 4096, 4097, 32767, 32768, 65535, 65536]
                 if kind == 'audit' else [0, 1, 3, 8, 19, 128, 511, 4096])
        for size in sizes:
            a = sorted(rng.sample(range(65536), size))
            draws = 6000 if kind == 'audit' else 160
            q = [rng.randrange(65536) for _ in range(draws)] + boundary
            for k in a[::max(1, size//50)]:
                q.extend([max(0, k-1), k, min(65535, k+1)])
            yield a, q, 1
    else:
        sizes = {'small':(15, 31, 65, 127), 'random':(2047,4097,10009,32768), 'nearby':(2047,4097,10009,32768)}
        for n in sizes[kind]:
            a = sorted(rng.sample(range(65536), n))
            if kind == 'nearby':
                key = rng.randrange(65536)
                q=[]
                for _ in range(4096):
                    key=(key+rng.randrange(-12,13)) % 65536
                    q.append(key)
            else:
                q=[rng.randrange(65536) for _ in range(4096)]
            yield a, q, {'small':150,'random':75,'nearby':160}[kind]


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--out', type=Path, required=True)
    dest = parser.parse_args().out
    dest.mkdir(parents=True, exist_ok=True)
    for i, kind in enumerate(('ordinary','audit','memory','witness')):
        emit(dest,kind,records(0xcaf1170+i,kind))
    for j, phase in enumerate(('screen','holdout')):
        for i, kind in enumerate(('small','random','nearby')):
            emit(dest,phase+'-'+kind,records(0xa33e140+11*j+i,kind))
