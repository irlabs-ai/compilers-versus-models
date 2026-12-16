"""Legal call sequences for the two held-back behavioral test sets."""

from bisect import bisect_left
import random
import struct

import cases


def searches(rng):
    # Both tables preserve every comparison, including absent-key insertion ranks.
    for width in (1, 4, 8, 16, 32, 97, 257, 1025):
        keys = list(range(width + 1))
        table = sorted(rng.sample(keys, rng.randrange(width + 1)))
        mapped = sorted(rng.sample(range(65536), len(keys)))
        answers = []
        for k in keys:
            i = bisect_left(table, k)
            answers.append(i if i < len(table) and table[i] == k else ~i)
        for values, queries in ((table, keys), ([mapped[v] for v in table], mapped)):
            data = struct.pack('<III', len(values), len(queries), 1)
            yield data + cases.pack('H', values + queries), cases.pack('i', answers)


def blocks(o, rng):
    for n in (4095, 4096, 4097, 8192):
        for count in (2, 96, 97, 128, 256):
            alphabet = rng.sample(range(256), count)
            for tail in (rng.choices(alphabet, k=n-count),
                         [alphabet[i % count] for i in range(n-count)],
                         [alphabet[0]] * (n-count)):
                yield o.record(bytes(alphabet + tail))


def trace_block(data):
    n = struct.unpack_from('<I', data)[0]
    return n in (4096, 8192) and len(set(data[8:8+n])) in (97, 256)


def restarts(o, rng):
    for mix in o.MIXES:
        for _ in range(12):
            raw, tokens = o.document(mix, rng)
            raw = raw[:4096]
            for count_only in (0, 1):
                cuts = sorted([0, len(raw), len(raw)] + [rng.randrange(len(raw)+1) for _ in range(6)])
                caps = sorted([0, 0, len(tokens)+1] + [rng.randrange(len(tokens)+1) for _ in range(6)])
                pairs = [(cut, 0 if count_only else cap) for cut, cap in zip(cuts, caps)]
                yield (struct.pack('<III', len(raw), len(pairs), count_only) + raw
                       + b''.join(struct.pack('<II', *pair) for pair in pairs)), None


def generate(work, seed):
    rng = random.Random(seed)
    o = cases.oracle(work)
    if work == 'croaring-search':
        yield from searches(rng)
    elif work == 'bzip2':
        yield from blocks(o, rng)
    elif work == 'jsmn':
        yield from restarts(o, rng)
    elif work == 'adler32':
        yield from o.checks('witness', seed)
    elif work == 'csparse-dfs':
        for n in (7, 31, 257):
            for family in o.MIXES:
                for mapped in (False, True):
                    yield o.record(n, family, rng, permutation=mapped, missing=mapped, subset=mapped)
    elif work == 'mini-gmp-addmul':
        for n in (1, 2, 7, 16, 63, 257):
            for alias in range(3):
                for pattern in range(7):
                    yield o.record(n, alias, 1, rng, pattern)
    elif work == 'musl-scalbn':
        for i in range(768):
            bits, n = o.sample(rng, i % 3)
            flags = rng.randrange(64) & 0x3d
            result, raised = o.oracle(bits, n)
            yield struct.pack('<QiI', bits, n, flags), struct.pack('<QI', result, 0x1f80 | flags | raised)
    elif work == 'flac-restore':
        for n in (0, 1, 15, 16, 17, 256):
            for order in range(5):
                for pattern in range(5):
                    _, warm, residuals, pcm = o.record(rng, order, n, pattern)
                    yield struct.pack('<II', order, n) + o.i32(warm + residuals), o.i32(pcm)
    elif work == 'webp-green':
        for words, a, b, n, passes in o.records(seed, 'witness'):
            raw = struct.pack('<IIIiI', len(words), a, b, n, passes) + o.packed(words)
            for i in range(max(n, 0)):
                words[b+i] = o.transform(words[a+i])
            yield raw, o.packed(words)
    else:
        raise ValueError(work)


def kind(work):
    return {'jsmn': 'probe', 'musl-scalbn': 'musl', 'flac-restore': 'flac'}.get(work, 'elf')
