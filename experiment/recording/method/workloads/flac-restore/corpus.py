"""Synthesize signed PCM, encode using finite differences, and retain the original as oracle."""
import argparse
import hashlib
import json
from pathlib import Path
import random
import struct

SEEDS={'ordinary':56109,'audit':907725,'memory':8136,'witness':64181,'screen':0x67182,'holdout':0x9837B}
MIXES=['low-order','high-order','mixed-blocks']
MASK=(1<<64)-1


def record(rng,order,n,pattern):
    limit=rng.choice([63,32767,262143,8388607]); phase=rng.randrange(5000)
    if pattern==0:
        seq=[rng.randint(-limit,limit) for _ in range(order+n)]
    elif pattern==1:
        seq=[((-limit) if ((i+phase)//17)%2 else limit) for i in range(order+n)]
    elif pattern==2:
        step=rng.randrange(1,35); seq=[abs(((phase+i*step)%(4*limit))-2*limit)-limit for i in range(order+n)]
    elif pattern==3:
        value=rng.randint(-limit,limit); seq=[value]*(order+n)
    else:
        seq=[]; value=rng.randint(-limit,limit)
        for _ in range(order+n):
            value=max(-limit,min(limit,value+rng.randint(-313,313))); seq.append(value)
    differences=seq
    for _ in range(order): differences=[b-a for a,b in zip(differences,differences[1:])]
    return order,seq[:order],differences,seq[order:]


def i32(vals):return struct.pack('<'+'i'*len(vals),*vals)


def make(out):
    out.mkdir(parents=True,exist_ok=True); manifest={}
    def emit(name,records,reps,timed):
        buf=bytearray(struct.pack('<III',timed,len(records),reps)); decoded=bytearray(); total=0
        for order,warm,res,pcm in records:
            buf.extend(struct.pack('<II',order,len(res))+i32(warm)+i32(res))
            decoded.extend(i32(pcm)); total += sum((x & 0xffffffff)*(i*2+1) for i,x in enumerate(pcm))
        ans=struct.pack('<Q',total*reps & MASK) if timed else bytes(decoded)
        (out/(name+'.in')).write_bytes(buf); (out/(name+'.out')).write_bytes(ans)
        manifest[name]={'records':len(records),'samples_per_pass':len(decoded)//4,'passes':reps,'input_sha256':hashlib.sha256(buf).hexdigest(),'output_sha256':hashlib.sha256(ans).hexdigest()}
    for name,nrecords in [('ordinary',90),('audit',670),('memory',32),('witness',30)]:
        rng=random.Random(SEEDS[name]); records=[]
        for t in range(nrecords):
            sizes = [0,1,2,3,7,8,15,16,31,32,63,64,127,255,256] if name!='audit' else [0,1,2,3,4,5,7,8,15,16,17,31,32,33,63,127,256,511,1024,4096,rng.randrange(2049)]
            n=rng.choice(sizes); records.append(record(rng,t%5,n,(t//5)%5))
        emit(name,records,1,0)
    for phase in ('screen','holdout'):
        for i,mix in enumerate(MIXES):
            rng=random.Random(SEEDS[phase]+i); records=[]
            for t in range(30):
                order=rng.choice([(0,1,1,2),(3,4,4),tuple(range(5))][i]); n=rng.choice(([512,1024,2048],[512,1024,2048],[31,63,96,127,257,1024,4096])[i]); records.append(record(rng,order,n,t%5))
            emit(phase+'-'+mix,records,(3400,1200,4000)[i],1)
    (out/'manifest.json').write_text(json.dumps(manifest,indent=2)+'\n')


if __name__=='__main__':
    parser=argparse.ArgumentParser(); parser.add_argument('--out',required=True,type=Path); make(parser.parse_args().out)
