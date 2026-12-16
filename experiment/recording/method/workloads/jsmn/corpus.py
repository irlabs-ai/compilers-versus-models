"""Generate JSON and exact byte-offset token trees together, without calling the parser."""
import argparse
import json
from pathlib import Path
import random
import struct

TOKENS, COUNT, ERROR_CODE, RESUME = range(4)
OBJECT, ARRAY, STRING, PRIMITIVE = range(1, 5)
MIXES = ('flat', 'nested', 'escaped')


def encoded(obj, ascii_only):
    """Construct the document while recording the byte spans and key-as-parent links."""
    raw, tokens = bytearray(), []
    def visit(value, parent, key=False):
        index = len(tokens)
        kind = {dict: OBJECT, list: ARRAY, str: STRING}.get(type(value), PRIMITIVE)
        token = [kind, len(raw), -1, 0, parent]
        tokens.append(token)
        if kind in (OBJECT, ARRAY):
            entries = value.items() if kind == OBJECT else enumerate(value)
            raw.extend(b'{' if kind == OBJECT else b'[')
            for n, (name, element) in enumerate(entries):
                if n:
                    raw.extend(b',')
                new_parent = index
                if kind == OBJECT:
                    new_parent = visit(name, index, key=True)
                    raw.extend(b':')
                visit(element, new_parent)
                token[3] += 1
            raw.extend(b'}' if kind == OBJECT else b']')
        else:
            raw.extend(json.dumps(value, ensure_ascii=ascii_only, allow_nan=False).encode('utf-8'))
        token[2] = len(raw)
        if kind == STRING:
            token[1] += 1
            token[2] -= 1
            token[3] = int(key)
        return index
    visit(obj, -1)
    return bytes(raw), tokens


def document(mix, rng):
    if mix == 'flat':
        obj = {f'k_{i}_{rng.randrange(100)}': rng.choice([rng.randrange(-999999, 999999), None, True, False, 'sample'])
               for i in range(rng.randint(4, 36))}
    elif mix == 'nested':
        obj = [0, True, 'leaf']
        for d in range(rng.randint(3, 21)):
            obj = [obj, d] if rng.getrandbits(1) else {'depth': d, 'next': obj}
    else:
        atoms = ['text', '\x00', '\t', '\n', '\\', '"', 'é', '水', '😀']
        obj = [''.join(rng.choices(atoms, k=rng.randint(5, 48))) for _ in range(rng.randint(4, 24))]
    return encoded(obj, rng.getrandbits(1))


def item(raw, tokens, mode=TOKENS, *, cap=None, prefix=0, initial_cap=0, partial=0, error=None, reps=1):
    cap = len(tokens) if cap is None else cap
    result = error if mode == ERROR_CODE else len(tokens)
    output = struct.pack('<iiI', result, partial, (result * reps) & 0xffffffff)
    if mode != ERROR_CODE:
        output += struct.pack('<IIi', len(raw), 0 if mode == COUNT else len(tokens), -1)
        if mode != COUNT:
            output += b''.join(struct.pack('<5i', *token) for token in tokens)
    if reps == 1:
        output += raw
    return struct.pack('<6I', len(raw), cap, mode, prefix, initial_cap, reps) + raw, output


def checks(name, seed):
    rng = random.Random(seed)
    yield item(b'', [])
    yield item(b' \t\r\n', [])
    errors = [(b']', -2), (b'[}', -2), (b'{', -3), (b'1', -3), (b'["a\\z"]', -2),
              (b'["\\u12XZ"]', -2), (b'["unterminated', -3), (b'[[0]', -3), (b'{"x":]', -2)]
    for doc, code in errors:
        yield item(doc, [], ERROR_CODE, cap=32, error=code)
    docs = [encoded(x, False) for x in [[], {}, ['', True, None], {'':'', 'é':'水'}, {'k':[1,{'x':2}]}]]
    for size in ([0, 1, 7, 15, 16, 31, 32, 63, 64, 255, 4095] if name == 'audit' else [0, 15, 16, 63]):
        docs.append(encoded(['x' * size + '\\"'], True))
    repetitions = {'ordinary': 2, 'witness': 1, 'audit': 100, 'memory': 5}[name]
    for mix in MIXES:
        docs.extend(document(mix, rng) for _ in range(repetitions))
    for raw, tokens in docs:
        yield item(raw, tokens)
        yield item(raw, tokens, COUNT, cap=0)
        yield item(raw, tokens, ERROR_CODE, cap=len(tokens)-1, error=-1)
        yield item(raw, tokens, RESUME, prefix=len(raw)-1, initial_cap=len(tokens), partial=-3)
        yield item(raw, tokens, RESUME, prefix=len(raw), initial_cap=0, partial=-1)


def timed(mix, seed):
    rng = random.Random(seed)
    records = [document(mix, rng) for _ in range(32)]
    # Repeated calls keep input generation and stdout serialization out of the timed inner loop.
    repeats = max(2, (80 << 20) // sum(len(raw) for raw, _ in records))
    for raw, tokens in records:
        yield item(raw, tokens, reps=repeats)


def generate(out):
    out.mkdir(parents=True, exist_ok=True)
    manifest = {}
    def save(name, cases):
        with (out / (name + '.in')).open('wb') as raw, (out / (name + '.out')).open('wb') as expected:
            for i, (data, gold) in enumerate(cases, start=1):
                raw.write(data)
                expected.write(gold)
        manifest[name] = {'records': i}
    for i, name in enumerate(('ordinary', 'audit', 'memory', 'witness')):
        save(name, checks(name, 0x4a5300 + i))
    for phase, seed in [('screen', 0x4a5350), ('holdout', 0x4a5370)]:
        for i, mix in enumerate(MIXES):
            save(phase + '-' + mix, timed(mix, seed+i))
    (out / 'manifest.json').write_text(json.dumps(manifest, sort_keys=True, indent=2) + '\n')


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--out', type=Path, required=True)
    generate(p.parse_args().out)
