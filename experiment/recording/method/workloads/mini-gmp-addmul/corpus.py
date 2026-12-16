"""Exact Python integer oracle for limb multiplication, addition, carry, and legal aliasing."""
import argparse
from pathlib import Path
import hashlib
import json
import random
import struct

MIXES = ('short', 'medium', 'long'); MASK=(1<<64)-1

def record(n, alias, repetitions, rng, pattern):
    offset=(n,0,1)[alias];count=n+offset
    if pattern%4==0: limbs=[MASK-i%2 for i in range(count)]
    elif pattern%4==1: limbs=[0 if i%4 else 1 << rng.randrange(64) for i in range(count)]
    else: limbs=[rng.getrandbits(64) for _ in range(count)]
    k=(0,1,MASK-1,MASK,1<<63,rng.getrandbits(64),rng.getrandbits(64))[pattern%7]
    original=struct.pack(f'<{count}Q',*limbs)
    data=struct.pack('<IIIQ',n,alias,repetitions,k)+original
    if alias==0:
        # With disjoint buffers, input is immutable. Modular summation of linear carry moments
        # avoids replaying a very long loop in Python while the timed native loop stays unchanged.
        value=int.from_bytes(original[:8*n],'little'); product=int.from_bytes(original[8*n:],'little')*k
        power=1<<(64*n);final=value+repetitions*product
        carry=(final//power)-((final-product)//power)
        # Sum i*(q_i-q_(i-1)) = R*q_R - sum(q_i, i=1..R-1), q_i=floor((value+i*product)/power).
        def floor_sum(size, modulus, slope, intercept):
            total=0
            while True:
                q,slope=divmod(slope,modulus);total+=size*(size-1)//2*q
                q,intercept=divmod(intercept,modulus);total+=size*q
                y=slope*size+intercept
                if y<modulus:return total
                size,intercept=divmod(y,modulus);modulus,slope=slope,modulus
        witness=(repetitions*(final//power)-floor_sum(repetitions,power,product,value))&MASK
        after=(final%power).to_bytes(8*n,'little')+original[8*n:]
    else:
        arr=bytearray(original);witness=0;power=1<<(64*n)
        for i in range(repetitions):
            old=int.from_bytes(arr[:8*n],'little');up=int.from_bytes(arr[8*offset:8*(offset+n)],'little')
            carry,lo=divmod(old+up*k,power);arr[:8*n]=lo.to_bytes(8*n,'little');witness=(witness+(i+1)*carry)&MASK
        after=arr
    return data,struct.pack('<QQ',carry,witness)+after


def generate(root):
    root.mkdir(parents=True,exist_ok=True);manifest={}
    def save(name,cases):
        records=list(cases);data=b''.join(x for x,_ in records);gold=b''.join(y for _,y in records)
        (root/(name+'.in')).write_bytes(data);(root/(name+'.out')).write_bytes(gold)
        manifest[name]={'records':len(records),'input_bytes':len(data),'output_bytes':len(gold),'input_sha256':hashlib.sha256(data).hexdigest(),'output_sha256':hashlib.sha256(gold).hexdigest()}
    for phase,seed,sizes in [('ordinary',0xA910,(1,2,3,7,17)),('audit',0xA920,tuple(range(1,85))+ (127,128,129,255,256,257,511,512,4095)),('memory',0xA930,(1,2,7,19,97)),('witness',0xA940,(1,3,9,32,139))]:
        rng=random.Random(seed);save(phase,(record(n,alias,1+i%7,rng,i+alias) for i,n in enumerate(sizes) for alias in range(3)))
    for phase,seed in [('screen',0xA951),('holdout',0xA961)]:
        for i,(mix,n,count,reps) in enumerate(zip(MIXES,(12,256,16384),(32,8,2),(60000,11000,695))):
            rng=random.Random(seed+i);save(phase+'-'+mix,(record(n,0,reps,rng,5+7*j) for j in range(count)))
    (root/'manifest.json').write_text(json.dumps(manifest,sort_keys=True,indent=2)+'\n')

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--out',required=True,type=Path);generate(p.parse_args().out)
