"""Construct bzip2 MTF-stage inputs and exact reference bytes, independent of the C encoder."""
import argparse
from collections import Counter
import hashlib
from itertools import groupby
import json
from pathlib import Path
import random
import struct

MIXES = ('text', 'records', 'random')
WORDS = (b'we hold these truths to be self evident that all forms of life ',
         b'the engine recorded a standard sequence for this block and the next ',
         b'in a quiet house a brown bird sat on a wall under the eaves ')


def rle_block(data):
    """bzip2's first RLE pass, before rotation sorting."""
    out = bytearray()
    for value, group in groupby(data):
        count = sum(1 for _ in group)
        while count:
            take = min(count, 255)
            out.extend([value] * min(4, take))
            if take >= 4:
                out.append(take - 4)
            count -= take
    return bytes(out)


def rotation_order(block):
    """Stable cyclic prefix doubling; ties are equivalent for this encoder."""
    n = len(block)
    order = list(range(n))
    ranks = list(block)
    width = 1
    while width < n:
        keys = [(rank, ranks[(i + width) % n]) for i, rank in enumerate(ranks)]
        order.sort(key=keys.__getitem__)
        previous = None
        rank = -1
        for i in order:
            if keys[i] != previous:
                rank += 1
                previous = keys[i]
            ranks[i] = rank
        if rank == n - 1:
            break
        width *= 2
    return order


def encoded(block, order):
    """List-index ranks, with the binary digits of (zero_count+1) below its MSB."""
    alphabet = sorted(set(block))
    recent = alphabet.copy()
    output = []
    pending = 0
    for pos in order:
        value = block[pos - 1]
        rank = recent.index(value)
        if rank:
            if pending:
                output.extend(int(bit) for bit in bin(pending + 1)[3:][::-1])
                pending = 0
            output.append(rank + 1)
            recent.insert(0, recent.pop(rank))
        else:
            pending += 1
    if pending:
        output.extend(int(bit) for bit in bin(pending + 1)[3:][::-1])
    eob = len(alphabet) + 1
    output.append(eob)
    frequencies = Counter(output)
    counts = [frequencies[i] if i <= eob else -777 for i in range(258)]
    compact = bytearray([0xa5]) * 256
    for index, byte in enumerate(alphabet):
        compact[byte] = index
    return len(alphabet), output, counts, compact


def record(block, repetitions=1):
    order = rotation_order(block)
    original = struct.pack(f'<{len(order)}I', *order)
    nuse, symbols, counts, compact = encoded(block, order)
    transformed = struct.pack(f'<{len(symbols)}H', *symbols)
    expected = (struct.pack('<iiQ', nuse, len(symbols), len(symbols) * repetitions) + compact +
                struct.pack('<258i', *counts) + transformed + original[len(transformed):] + block)
    return struct.pack('<II', len(block), repetitions) + block + original, expected


def input_text(n, rng):
    out = bytearray()
    while len(out) < n:
        out.extend(rng.choice(WORDS))
        if rng.randrange(6) == 0:
            out.extend(str(rng.randrange(200)).encode() + b' ')
    return bytes(out[:n])


def input_records(n, rng):
    out = bytearray()
    last = rng.randrange(256)
    while len(out) < n:
        last = (last + rng.randrange(1, 9)) % 65536
        out.extend(struct.pack('<2sHII4s', b'R1', last, rng.randrange(8), rng.randrange(65536), rng.choice((b'fish', b'bird', b'leaf'))))
    return bytes(out[:n])


def samples(family, n, rng):
    if family == 'text':
        return input_text(n, rng)
    if family == 'records':
        return input_records(n, rng)
    return bytes(rng.randrange(256) for _ in range(n))


def audit_cases(seed):
    rng = random.Random(seed)
    # Exercise the transitions between successive zero-run code lengths.
    for size in (1, 2, 3, 4, 7, 8, 15, 16, 31, 32, 63, 64, 127, 128, 255, 256, 511, 512):
        yield bytes([rng.randrange(256)]) * size
        yield (b'ab' * size)[:size]
    for alphabet in (2, 3, 7, 16, 31, 64, 127, 128, 254, 255, 256):
        symbols = rng.sample(range(256), alphabet)
        yield bytes(symbols + rng.choices(symbols, k=2 * alphabet))
    for _ in range(75):
        n = rng.randrange(1, 450)
        yield rle_block(samples(rng.choice(MIXES), n, rng))


def generate(root):
    root.mkdir(parents=True, exist_ok=True)
    manifest = {}

    def save(name, rows):
        inputs = bytearray()
        outputs = bytearray()
        count = 0
        for block, repetitions in rows:
            data, expected = record(block, repetitions)
            inputs.extend(data)
            outputs.extend(expected)
            count += 1
        (root / (name + '.in')).write_bytes(inputs)
        (root / (name + '.out')).write_bytes(outputs)
        manifest[name] = {'records': count, 'input_bytes': len(inputs), 'output_bytes': len(outputs),
                          'input_sha256': hashlib.sha256(inputs).hexdigest(), 'output_sha256': hashlib.sha256(outputs).hexdigest()}

    rng = random.Random(0x425A01)
    ordinary = [b'\xff', b'\x00' * 15, b'\xfc\x02\xfc', bytes(range(256))]
    ordinary += [rle_block(samples(mix, n, rng)) for n in (2, 17, 192, 555) for mix in MIXES]
    save('ordinary', ((b, 1) for b in ordinary))
    save('audit', ((b, 1) for b in audit_cases(0x425A02)))
    save('memory', ((b, 1) for b in (b'\x00', b'\xff' * 8, bytes(range(256)), bytes(reversed(range(256))), rle_block(input_records(733, rng)))))
    save('witness', ((rle_block(samples(mix, 773, rng)), 1) for mix in MIXES))
    for phase, seed in (('screen', 0x425A10), ('holdout', 0x425A20)):
        for index, mix in enumerate(MIXES):
            rng = random.Random(seed + index)
            rows = [(rle_block(samples(mix, n, rng)), (8000, 680, 230)[index]) for n in (4093, 2053)]
            save(phase + '-' + mix, rows)
    (root / 'manifest.json').write_text(json.dumps(manifest, sort_keys=True, indent=2) + '\n')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', required=True, type=Path)
    generate(parser.parse_args().out)
