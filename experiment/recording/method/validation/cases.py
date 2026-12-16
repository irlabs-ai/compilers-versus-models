"""Finite test domains. One yielded item is independently replayable, optionally with one batch header."""
import importlib.util
import itertools
from pathlib import Path
import random
import struct

import os
ROOT = Path(__file__).resolve().parents[1]
# The current run owns every executable and probe. Source files live in the package.
AUDIT_ROOT = Path(os.environ.get('BENCH_AUDIT_ROOT', '.')).resolve()
ARTIFACTS = AUDIT_ROOT / 'artifacts' 
SEED = 0x2A0D17
ARMS = tuple(os.environ.get('BENCH_ARMS', 'O0,O3').split(','))
WORKS = tuple(sorted(p.name for p in (ROOT/'workloads').iterdir() if p.is_dir()))


def oracle(work):
    spec = importlib.util.spec_from_file_location('oracle', ROOT/'workloads'/work/'corpus.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def pack(kind, items):
    return struct.pack(f'<{len(items)}{kind}', *items)


def adler(o, rng):
    for size in range(3):
        for row in itertools.product(range(256), repeat=size):
            yield o.record(1, bytes(row))
    for length in sorted({0,1,2,3, *range(13,20), *range(29,36), *range(61,68),
                          255,256,257,511,512,513,1023,1024,1025,5551,5552,5553,11103,11104,11105}):
        for off in range(64):
            seed = rng.choice((0,1,0xfff0fff0,0xfff00000,0x0000fff0))
            data = rng.choice((b'\xff', b'\x00', b'\x80', bytes([off, 255-off])))
            yield o.record(seed, (data*((length+len(data)-1)//len(data)))[:length], off)
    for length in (2**16-1,2**16,2**16+1,5552*32-1,5552*32,5552*32+1,2**21):
        data = b'\xff'*length
        split = length//2 + 1
        start = 0xfff0fff0
        middle = o.checksum(start, data[:split])
        # Split reuse is exercised via independent calls with the expected intermediate state.
        yield o.record(start,data,63); yield o.record(start,data[:split],1); yield o.record(middle,data[split:],3)


def bzip(o, rng):
    for n in range(1,9):
        for symbols in itertools.product((0, 127, 255), repeat=n):
            yield o.record(bytes(symbols))
    for alphabet in (4,15,16,17,31,32,33,63,64,65,127,128,129,254,255,256):
        values = rng.sample(range(256),alphabet)
        for seq in (values, list(reversed(values)), values*3, rng.choices(values,k=1024)):
            yield o.record(bytes(seq))
    for bit in range(1,16):
        for shift in (-1,0,1):
            n = 2**bit+shift
            yield o.record(b'\xfe'*n)
    # Every cyclic rotation ties on a constant block, including the maximum legal block.
    for n in (899999,900000):
        block=b'\xff'*n
        indices=pack('I',range(n))
        used,symbols,counts,mapping=o.encoded(block,range(n))
        encoded=pack('H',symbols)
        yield (struct.pack('<II',n,1)+block+indices,
               struct.pack('<iiQ',used,len(symbols),len(symbols))+mapping+pack('i',counts)+encoded+indices[len(encoded):]+block)


def graphs(o, rng):
    # Include every directed adjacency matrix at both sizes, with ascending neighbors.
    for n,mask in itertools.chain.from_iterable(((size,mask) for mask in range(1<<(size*size))) for size in (3,4)):
        adj = [[j for j in range(n) if mask & (1<<(n*i+j))] for i in range(n)]
        orders=itertools.permutations(range(n)) if n==3 else [tuple(range(n))]
        for roots in orders:
            offsets = [0,*itertools.accumulate(map(len,adj))]
            edges = list(itertools.chain.from_iterable(adj))
            seen=set(); finished=[]
            def visit(v):
                if v in seen: return
                seen.add(v)
                for child in adj[v]: visit(child)
                finished.append(v)
            for root in roots: visit(root)
            data = struct.pack('<5I',n,len(edges),n,0,1)+pack('I',offsets+edges+list(roots))
            yield data, struct.pack('<qQ',0,n)+pack('q',list(reversed(finished))+[-v-2 for v in offsets[:n]]+[offsets[n]])
    for n in (7,31,257,4097,32767):
        for family in o.MIXES:
            for mapped in (False,True):
                yield o.record(n,family,rng,permutation=mapped,missing=mapped,subset=mapped)


def flac(o, rng):
    def encode(seq,order):
        diff=list(seq)
        for _ in range(order): diff=[b-a for a,b in zip(diff,diff[1:])]
        return struct.pack('<II',order,len(diff))+pack('i',seq[:order])+pack('i',diff), pack('i',seq[order:])
    for order in range(5):
        for seq in itertools.product((-17,0,17), repeat=7): yield encode(seq,order)
        for n in (0,1,2,3,4,7,8,9,15,16,17,31,32,33,63,64,65,255,256,257,4097,65535):
            # The coefficient absolute sums and all reference intermediates fit int32.
            for wave in ((1,-1), (0,1,0,-1), (0,0,0,1,0,0,0)):
                yield encode([wave[i%len(wave)]*((1<<26)-1) for i in range(n+order)],order)
    for value in (-(1<<31),(1<<31)-1):
        yield encode([value]*257,0); yield encode([value]*258,1)


def scalbn(o, rng):
    def case(bits,n,flags):
        v,status=o.oracle(bits,n)
        return struct.pack('<QiI',bits,n,flags),struct.pack('<QI',v,0x1f80|status|flags)
    for field in range(2048):
        for mant in (0,1,2,(1<<51)-1,1<<51,o.FRAC-1,o.FRAC):
            for sign in (0,1):
                bits=(sign<<63)|(field<<52)|mant
                for n in (-2147483648,-field-53,-field-1,-field,1-field,0,2046-field,2047-field,2147483647):
                    yield case(bits,n,rng.randrange(64)&0x3d)
    # Even/odd quotients immediately below, at and above the halfway point.
    for shift in range(1,54):
        for q in (0,1,2,3,(1<<max(0,52-shift))-1):
            for d in (-1,0,1):
                mant=(q<<shift)+(1<<(shift-1))+d
                if not 0<mant<=o.FRAC: continue
                for flag in range(64):
                    if flag & 2: continue
                    yield case(mant,-shift,flag)


def roaring(o, rng):
    from bisect import bisect_left
    def case(values,keys):
        answers=[]
        for key in keys:
            i=bisect_left(values,key); answers.append(i if i<len(values) and values[i]==key else ~i)
        return struct.pack('<3I',len(values),len(keys),1)+pack('H',values)+pack('H',keys),pack('i',answers)
    for mask in range(1<<12):
        table=[2*i+1 for i in range(12) if mask & (1<<i)]
        yield case(table,list(range(25))+[65535])
    keys=list(range(65536))
    for n in (0,1,3,4,7,8,9,31,32,33,127,255,256,257,4095,16384,32767,32768,32769,49151,49152,49153,65534,65535,65536):
        yield case(sorted(rng.sample(range(65536),n)),keys)


def gmp(o, rng):
    for n in list(range(1,65))+[127,128,129,255,256,257,511,512,513,4097]:
        for alias in range(3):
            for pat in range(12): yield o.record(n,alias,1,rng,pat)


def gmp_overlap(o,rng):
    mask=(1<<64)-1
    for n in list(range(1,49))+[63,64,65,127,128,129,255,256]:
        for gap in range(n+1):
            for k in (mask,1<<63,rng.getrandbits(64)):
                count=n+gap
                words=([mask]*count if k==mask else [i%2*mask for i in range(count)] if k==1<<63 else [rng.getrandbits(64) for _ in range(count)])
                raw=pack('Q',words); width=8*n
                total=int.from_bytes(raw[:width],'little')+k*int.from_bytes(raw[8*gap:8*gap+width],'little')
                carry,low=divmod(total,1<<(64*n))
                yield struct.pack('<IIQ',n,gap,k)+raw,struct.pack('<Q',carry)+low.to_bytes(width,'little')+raw[width:]


def webp(o,rng):
    for n in sorted({*range(0,67),127,128,129,255,256,257}):
        for d in range(-n,n+1):
            a=2+max(0,-d); b=a+d
            words=[rng.getrandbits(32) for _ in range(max(a,b)+n+3)]
            raw=pack('I',words)
            for i in range(n): words[b+i]=o.transform(words[a+i])
            yield struct.pack('<IIIiI',len(words),a,b,n,1)+raw,pack('I',words)
    for n in (-2147483648,-65536,-1): yield struct.pack('<IIIiI',1,1,1,n,1)+b'abcd', b'abcd'


def parser(o,rng):
    for _ in range(160):
        for mix in o.MIXES:
            raw,tokens=o.document(mix,rng)
            yield o.item(raw,tokens); yield o.item(raw,tokens,o.COUNT,cap=0)
            yield o.item(raw,tokens,o.ERROR_CODE,cap=len(tokens)-1,error=-1)


def schedules(o,rng):
    documents=[bytes(row) for n in range(5) for row in itertools.product(b'[]"\\0:',repeat=n)]
    documents += [b'["'+b'a'*n+end for n in (0,1,7,8,15,16,31,32,63,127) for end in
                  (b'\\u0041"]',b'\\uD83D\\uDE00"]',b'\\u12xz"]',b'\\',b'\x00"]',b'\x80"]')]
    documents += [o.document(rng.choice(o.MIXES),rng)[0][:180] for _ in range(150)]
    for byte in range(256):
        for prefix,suffix in [(b'["',b'"]'),(b'["\\',b'"]'),(b'["\\u00',b'0"]'),(b'[0',b']'),(b'{"a":',b'}')]:
            documents.append(prefix+bytes([byte])+suffix)
    for text in documents:
        for mode in (0,1):
            # Preserve a growing prefix; vary capacity independently of available input.
            points=[(0,0)]+[(i,min(32,i//2)) for i in range(1,len(text)+1)]+[(len(text),40)]
            if mode: points=[(i,0) for i in dict.fromkeys(x for x,_ in points)]
            yield struct.pack('<III',len(text),len(points),mode)+text+b''.join(struct.pack('<II',*s) for s in points),None


def color_shard(shard,layout,tiles=32768):
    raw=struct.pack('<III',shard,layout,tiles)
    return raw,raw+struct.pack('<Q',tiles*4096)


def separate_colors(o,rng):
    for shard in range(32): yield color_shard(shard,0)


def inplace_colors(o,rng):
    for shard in range(32): yield color_shard(shard,1)


SUITES={'adler32':[('checksum','elf',adler)], 'bzip2':[('mtf','elf',bzip)],
    'csparse-dfs':[('graphs','elf',graphs)], 'flac-restore':[('prediction','flac',flac)],
    'musl-scalbn':[('exponents','musl',scalbn)], 'croaring-search':[('search','elf',roaring)],
    'mini-gmp-addmul':[('carry','elf',gmp),('alias','probe',gmp_overlap)],
    'webp-green':[('pixels','elf',webp),('colors-separate','color',separate_colors),('colors-inplace','color',inplace_colors)],
    'jsmn':[('trees','elf',parser),('restarts','probe',schedules)]}


def records(work, make):
    return make(oracle(work),random.Random(SEED))


def batch_input(kind,rows):
    prefix=struct.pack('<III',0,len(rows),1) if kind in ('flac','musl') else b''
    return prefix+b''.join(x for x,_ in rows)
