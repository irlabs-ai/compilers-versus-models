"""Contract inputs common to every implementation. Raw scalar records retain native flags."""
import gzip
import itertools
import random
import struct
from bisect import bisect_left
from common import read, require, sha
import cases


def scalar(run):
    folder=run/'candidate-audit/musl-scalbn/exponents'
    audit=read(folder/'audit.json'); o=cases.oracle('musl-scalbn')
    for i,batch in enumerate(audit['batches']):
        values=[]
        for key in ('input','expected'):
            meta=batch[key]; blob=gzip.decompress((folder/f'{i:04}'/meta['file']).read_bytes())
            require(sha(blob)==meta['sha256'], 'scalar batch hash');values.append(blob)
        if not i:
            index=237; row=values[0][12+16*index:12+16*(index+1)]
            require(struct.unpack('<QiI',row)==(0x001fffffffffffff,-1,0x10),'archived rounding case')
            yield 'rounding-witness',struct.pack('<III',0,1,1)+row,values[1][index*12:(index+1)*12]
        yield f'exponents-{i:02}',*values
    # Nine original exponents per field did not straddle musl's two staged scaling boundaries.
    rows=[]
    for field in (0,1,2,52,53,54,916,917,918,968,969,970,1022,1023,1885,1886,1887,1937,1938,1939,2045,2046,2047):
        for mant in (0,1,2,(1<<51)-1,1<<51,(1<<52)-2,(1<<52)-1):
            for sign in (0,1):
                for n in (-2147483648,-3000,-1992,-1991,-1990,-1024,-1023,-1022,-1021,-1,0,1,52,53,970,1023,1024,1992,2047,2147483647):
                    bits=sign<<63|field<<52|mant
                    v,s=o.oracle(bits,n)
                    rows.append((struct.pack('<QiI',bits,n,0),struct.pack('<QI',v,0x1f80|s)))
    yield 'staged-boundaries',cases.batch_input('musl',rows), b''.join(e for _,e in rows)


def extra(work):
    rows=[]
    if work=='adler32':
        o=cases.oracle(work)
        for n,off in itertools.product(list(range(161))+list(range(5536,5570)),(0,1,15,31)):
            rows.append(o.record(0xfff0fff0,bytes([255])*n,off))
    if work=='croaring-search':
        for n in (8,128,511,8191,8192,8193,16384,32768,49153,65000):
            for gap in (0,1,511,512,513,1024,16384,32767):
                if n+gap>65536:continue
                for pivot in (1,n//2,n-1):
                    table=list(range(pivot))+list(range(pivot+gap,n+gap)); keys=sorted({0,1,n-1,n,min(65535,n+gap),65535,*[v for k in (pivot,pivot+gap,n//2) for v in (k-1,k,k+1) if 0<=v<=65535]});ans=[]
                    for k in keys:
                        i=bisect_left(table,k); ans.append(i if i<n and table[i]==k else ~i)
                    rows.append((struct.pack('<3I',n,len(keys),1)+cases.pack('H',table+keys),cases.pack('i',ans)))
    if work=='croaring-search':
        for n in (8192,16384,32768):
            t=list(range(8192,8192+n));keys=[0,1,8191,8192,8193,8192+n-1,65535]
            ans=[bisect_left(t,k) if k in range(8192,8192+n) else ~bisect_left(t,k) for k in keys]
            rows.append((struct.pack('<3I',n,len(keys),1)+cases.pack('H',t+keys),cases.pack('i',ans)))
    if work=='bzip2':
        o=cases.oracle(work);rng=random.Random(847105)
        for n in (1,2,3,7,8,17,255,256,1024):
            for alphabet in (1,2,8,17,256):rows.append(o.record(bytes(rng.randrange(alphabet) for _ in range(n))))
    if rows:
        yield 'boundaries',b''.join(i for i,_ in rows),b''.join(e for _,e in rows)
