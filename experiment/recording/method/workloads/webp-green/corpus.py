"""Test every output and guard word against independent channel-wise color arithmetic."""
import argparse
from array import array
from pathlib import Path
import random
import struct
import sys


def packed(words):
    data = array('I', words)
    if sys.byteorder != 'little':
        data.byteswap()
    return data.tobytes()


def transform(word, times=1):
    blue, green, red, alpha = word.to_bytes(4, 'little')
    return int.from_bytes(bytes(((blue+green*times)%256, green,(red+green*times)%256,alpha)), 'little')


def emit(out, name, records):
    with (out/(name+'.in')).open('wb') as src, (out/(name+'.out')).open('wb') as dst:
        for words, a, b, n, passes in records:
            src.write(struct.pack('<IIIiI',len(words),a,b,n,passes))
            src.write(packed(words))
            if a == b:
                for i in range(max(0,n)):
                    words[a+i] = transform(words[a+i],passes)
            elif n > 0 and (b+n <= a or a+n <= b):
                words[b:b+n] = [transform(w) for w in words[a:a+n]]
            else:
                for _ in range(passes):
                    for i in range(max(0,n)):
                        words[b+i]=transform(words[a+i])
            dst.write(packed(words))


def records(seed, kind):
    rng = random.Random(seed)
    def pixels(length):
        return [rng.getrandbits(32) for _ in range(length)]
    if kind == 'ordinary':
        for n in (-1,0,1,3,16):
            count=max(0,n)
            yield ([0xff00ffff,0xff0101ff,0x80ff01ff,0x01020304]*9)[:2*count+1],0,count,n,1
    elif kind in ('audit','memory','witness'):
        sizes = list(range(65))+[127,128,129,255,256,257,511,1024,4097] if kind=='audit' else [0,1,2,3,7,8,15,16,17,31,32,33,127,129]
        for n in sizes:
            offsets = [0, 1, -1, 2, -2, 3, -3, 4, -4, 7, -7, n, -n] if kind=='audit' else [0,1,-1,n]
            for displacement in sorted(set(offsets)):
                a=max(0,-displacement); b=a+displacement
                length=max(a,b)+n
                words=pixels(length)
                if length:
                    words[rng.randrange(length)]=rng.choice((0,0xffffffff,0x00ff00ff,0xff000000,0x7f80ff01))
                yield words,a,b,n,1
        yield [0x12345678,0xffffffff],2,2,-17,1
    else:
        sizes={'strips':[1,2,3,5,8,15,17,23,31,47,63,97]*3,'inplace':[639,641,1279,1920,2049,3839,4096,7680], 'separate':[641,1279,1920,2049,3839,4096,7680,8191]}[kind]
        passes={'strips':95063,'inplace':5869,'separate':5119}[kind]
        for i,n in enumerate(sizes):
            a=i%4; b=a if kind=='inplace' else a+n+i%3
            yield pixels(b+n),a,b,n,passes


if __name__=='__main__':
    parser=argparse.ArgumentParser()
    parser.add_argument('--out',type=Path,required=True)
    dest=parser.parse_args().out; dest.mkdir(parents=True,exist_ok=True)
    for i,kind in enumerate(('ordinary','audit','memory','witness')):
        emit(dest,kind,records(0xb53144+i,kind))
    for j,phase in enumerate(('screen','holdout')):
        for i,kind in enumerate(('strips','inplace','separate')):
            emit(dest,phase+'-'+kind,records(0x88ace11+13*j+i,kind))
