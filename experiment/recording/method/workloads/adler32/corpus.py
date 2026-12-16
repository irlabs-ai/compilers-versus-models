"""Generate zlib checksum calls and independent Adler sums, with unbounded intermediate arithmetic."""
import argparse
import json
from pathlib import Path
import random
import struct

MOD = 65521
MIXES = {'short': (1, 4, 15, 16, 17, 31, 32, 64, 96, 128, 255),
         'mixed': (1, 15, 17, 64, 256, 2048, 5551, 5552, 5553, 16384),
         'long': (128 << 10, 256 << 10, 512 << 10, 1 << 20)}


def checksum(seed, data):
    a, b = seed & 65535, seed >> 16
    for byte in data:
        a += byte
        b += a
    return a % MOD | (b % MOD) << 16


def record(seed, data, offset=0, reps=1, null=False):
    value = 1 if null else checksum(seed, data)
    return (struct.pack('<5I', seed, len(data), offset, reps, null) + data,
            struct.pack('<QQ', value, value * reps) + (data if reps == 1 else b''))


def checks(phase, seed):
    rng = random.Random(seed)
    assert checksum(1, b'Wikipedia') == 0x11e60398
    yield record(0, b'', null=True)
    yield record((MOD - 1) << 16, b'', null=True)
    yield record(1, b'Wikipedia')
    lengths = [0, 1, 2, 15, 16, 17, 31, 32, 33, 5551, 5552, 5553, 11103, 11104, 11105, 65536]
    if phase == 'witness':
        lengths = [1, 17, 5553, 11105]
    if phase == 'audit':
        lengths += list(range(64)) + [rng.randrange(66000) for _ in range(120)]
    for k, n in enumerate(lengths):
        for data in (bytes(n), b'\xff' * n, rng.randbytes(n)):
            initial = (MOD - 1) * 65537 if k % 2 == 0 else rng.randrange(MOD) | rng.randrange(MOD) << 16
            yield record(initial, data, rng.randrange(32))


def timed(mix, seed):
    rng = random.Random(seed)
    lengths = list(MIXES[mix]) * (4 if mix != 'long' else 1)
    rng.shuffle(lengths)
    calls = max(2, (256 << 20) // sum(lengths))
    for n in lengths:
        yield record(rng.randrange(MOD) | rng.randrange(MOD) << 16, rng.randbytes(n), rng.randrange(32), calls)


def generate(out):
    out.mkdir(parents=True, exist_ok=True)
    manifest = {}
    def save(name, rows):
        with (out / (name + '.in')).open('wb') as raw, (out / (name + '.out')).open('wb') as gold:
            for i, (data, expected) in enumerate(rows, start=1):
                raw.write(data)
                gold.write(expected)
        manifest[name] = {'records': i}
    for i, name in enumerate(('ordinary', 'audit', 'memory', 'witness')):
        save(name, checks(name, 0xAD3290 + i))
    for phase, seed in [('screen', 0xADC101), ('holdout', 0xADC201)]:
        for i, mix in enumerate(MIXES):
            save(phase + '-' + mix, timed(mix, seed + i))
    (out / 'manifest.json').write_text(json.dumps(manifest, indent=2, sort_keys=True) + '\n')


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--out', type=Path, required=True)
    generate(p.parse_args().out)
