"""Exact integer reference for binary64 scaling under round-to-nearest-even, x86 SSE2."""
import argparse
import hashlib
import json
from pathlib import Path
import random
import struct

MASK = (1 << 64) - 1
FRAC = (1 << 52) - 1
QUIET = 1 << 51
SEEDS = {'ordinary': 71209, 'audit': 827031, 'memory': 61713, 'witness': 38777,
         'screen': 0x358104, 'holdout': 0x971A02}
MIXES = ['ordinary-scales', 'normal-edges', 'gradual-underflow']


def oracle(bits, n):
    sign, e, mant = bits & (1 << 63), (bits >> 52) & 2047, bits & FRAC
    if e == 2047:
        return (bits | QUIET, 1) if mant and not mant & QUIET else (bits, 0)
    if e == 0 and not mant:
        return bits, 0
    m = mant | ((1 << 52) if e else 0)
    p = (e if e else 1) - 1075 + n
    top = p + m.bit_length() - 1
    if top > 1023:
        return sign | (2047 << 52), 0x28
    if top >= -1022:
        return sign | ((top + 1023) << 52) | ((m << (53 - m.bit_length())) & FRAC), 0
    shift = -1074 - p
    if shift <= 0:
        return sign | (m << -shift), 0
    if shift > 54:
        return sign, 0x30
    q, r = divmod(m, 1 << shift)
    rounded = q + (r * 2 > 1 << shift or (r * 2 == 1 << shift and bool(q & 1)))
    # SSE2 on Intel sets underflow for an inexact result even at the halfway
    # point immediately below the minimum normal, which rounds to normal.
    return sign | rounded, 0x30 if r else 0


def sample(rng, mix):
    sign = rng.getrandbits(1) << 63
    if mix == 0:
        e, n = rng.randrange(256, 1792), rng.randint(-72, 72)
    elif mix == 1:
        e = rng.randrange(1, 2047)
        n = rng.choice([1-e, 2046-e, -e, 2047-e, rng.randint(-3072, 3072)]) + rng.randrange(-3,4)
    else:
        e = rng.randrange(0, 60)
        n = rng.choice([rng.randint(-90, -1), rng.randrange(-3, 12), -e-rng.randrange(56), rng.randrange(1, 1025)])
    return sign | (e << 52) | rng.getrandbits(52), n


def checks(name):
    rng = random.Random(SEEDS[name]); rows = []
    if name in ('memory', 'witness'):
        # Valgrind 3.19 does not emulate MXCSR sticky exception flags. Keep
        # native ordinary/audit exhaustive; instrument only exact products.
        count = 110 if name == 'memory' else 120
        examples = [(0,2147483647),(1<<63,-2147483648),(2047<<52,1071),
                    ((2047<<52)|QUIET|701,-3141),(1,1074),((1<<52),-52),
                    ((1023<<52),-1023),((2046<<52),-2045)]
        return [(*(examples[i%len(examples)] if i%3 else sample(rng,0)),0) for i in range(count)]
    if name in ('ordinary', 'audit'):
        special = [0,1,2,3,FRAC,1<<52,(1<<52)+1,(2<<52)-1,1023<<52,2046<<52,
                   (2047<<52)-1,2047<<52,(2047<<52)+1,(2047<<52)|QUIET|0x4512]
        offsets = [-2147483648,-4096,-2098,-1075,-1074,-1023,-1022,-54,-53,-2,-1,0,1,2,53,1022,1023,1024,2098,2147483647]
        rows += [(x | (s<<63), n) for x in special for s in (0,1) for n in offsets]
    count = {'ordinary': 400,'audit': 18000,'memory': 110,'witness': 120}[name]
    rows += [sample(rng, i%3) for i in range(count)]
    return [(x,n,rng.choice([0,0,0,1,4,8,16,32,0x3d])) for x,n in rows]


def make(out):
    out.mkdir(parents=True,exist_ok=True); manifest = {}
    def emit(name,rows,reps,timed):
        buf = struct.pack('<III',timed,len(rows),reps) + b''.join(struct.pack('<QiI',*r) for r in rows)
        ans = [oracle(x,n) for x,n,f in rows]
        if timed:
            expected=struct.pack('<Q',sum(val*(2*i+1) for i,(val,_) in enumerate(ans))*reps & MASK)
        else:
            expected=b''.join(struct.pack('<QI',val,0x1f80|f|rows[i][2]) for i,(val,f) in enumerate(ans))
        (out/(name+'.in')).write_bytes(buf); (out/(name+'.out')).write_bytes(expected)
        manifest[name] = {'records':len(rows),'passes':reps,'input_sha256':hashlib.sha256(buf).hexdigest(),'output_sha256':hashlib.sha256(expected).hexdigest()}
    for name in ('ordinary','audit','memory','witness'):
        emit(name,checks(name),1,0)
    for phase in ('screen','holdout'):
        for i,mix in enumerate(MIXES):
            rng=random.Random(SEEDS[phase]+i); rows=[(*sample(rng,i),0) for _ in range(8192)]
            emit(phase+'-'+mix,rows,(5000,1050,710)[i],1)
    (out/'manifest.json').write_text(json.dumps(manifest,indent=2)+'\n')


if __name__=='__main__':
    parser=argparse.ArgumentParser(); parser.add_argument('--out',required=True,type=Path); make(parser.parse_args().out)
