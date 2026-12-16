"""Coverage-guided differential search over jsmn documents and incremental API schedules."""
import argparse
from concurrent.futures import ProcessPoolExecutor
from contextlib import ExitStack
import fcntl
import gzip
import hashlib
import json
from pathlib import Path
import random
import struct
import subprocess
import sys
import time

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
import cases
import native
from run import retain_witness

SEEDS=(11939,28771,42187)
BATCH=64
EDGE_BYTES=256
START=(b'',b'null',b'[]',b'{}',b'{"k":[null,true,false]}',b' [12,{},[]] ',b'"\\u001f"',b'["\\\\", "\\\""]',b'{"a": {"b": [0]}}')
TOKENS=(b'[',b']',b'{',b'}',b',',b':',b'"',b'\\',b'\\u',b'\\u1234',b'\\uDFFF',b'\x00',b'\xff',b'\r\n',b'true',b'-123',b'"a"',b'0',b' ')
STREAMS=('input','expected','coverage')


def mutate(rng,parents):
    data=rng.choice(parents); i=rng.randrange(len(data)+1); j=rng.randint(i,len(data)); token=rng.choice(TOKENS)
    text=rng.choice((data[:i]+token+data[i:],data[:i]+data[j:],data[:i]+bytes([rng.randrange(256)])+data[i+1:],
                     data[:i]+rng.choice(parents)[:30]+data[j:],b'['+data+b']',b'{"k":'+data+b'}',
                     data[:i]+token*rng.choice((2,4,8,16))+data[j:],data[:i]+data[i:j]*2+data[j:]))[:128]
    mode=rng.randrange(4)==0; count=rng.randrange(1,8)
    cuts=sorted([rng.randrange(len(text)+1) for _ in range(count)]+[len(text)]*2)
    capacities=sorted([rng.randint(0,rng.choice((1,4,8,16))) for _ in range(count+1)]+[24])
    row=struct.pack('<III',len(text),len(cuts),int(mode))+text+b''.join(struct.pack('<II',c,0 if mode else cap) for c,cap in zip(cuts,capacities))
    return text,row


def instrument(dest):
    work=cases.ROOT/'workloads/jsmn'; obj=dest/'traced.o'; exe=dest/'traced-parser'
    subprocess.run(['gcc','-O0','-fPIE','-fsanitize-coverage=trace-pc','-c',str(work/'target.c'),'-o',str(obj)],check=True)
    subprocess.run(['gcc','-O2','-fPIE','-pie','-fno-builtin-fwrite',str(work/'probe.c'),str(Path(__file__).with_name('coverage.c')),str(obj),'-Wl,--wrap=fwrite,-z,relro,-z,now,-z,noexecstack,--build-id=none','-o',str(exe)],check=True)
    return exe


def lane(root,seed,seconds):
    dest=root/'parser-search'/str(seed);dest.mkdir(); probes=root/'jsmn/probes'
    exes={a:probes/a for a in cases.ARMS}; traced=dest.parent/'traced-parser'
    keep=list(START); observed=0; known=set(); rng=random.Random(seed); batches=[]; start=time.monotonic()
    with ExitStack() as stack:
        streams={k:stack.enter_context(gzip.open(dest/(k+'.gz'),'wb',compresslevel=3)) for k in STREAMS}
        launch_lock=stack.enter_context((dest.parent/'launch.lock').open('a'))
        while not batches or time.monotonic()-start<seconds:
            rows=[mutate(rng,keep) for _ in range(BATCH)]; data=b''.join(row for _,row in rows)
            info={}; gold=None; passed=True
            for arm,exe in [*exes.items(),('coverage',traced)]:
                # The lab process limit is per UID. Serialize sandbox startup across lanes.
                fcntl.flock(launch_lock,fcntl.LOCK_EX)
                try:
                    for attempt in range(6):
                        proc=subprocess.run(native.launch(exe),input=data,capture_output=True,timeout=50)
                        if proc.returncode!=1 or proc.stderr not in (
                            b"bwrap: Can't fork for pid 1: Resource temporarily unavailable\n",
                            b"bwrap: Creating new namespace failed: Resource temporarily unavailable\n"): break
                        if attempt==5: raise RuntimeError(proc.stderr.decode())
                        time.sleep(0.1*(attempt+1))
                finally: fcntl.flock(launch_lock,fcntl.LOCK_UN)
                if arm=='O0': gold=proc.stdout
                expected_stderr=len(rows)*EDGE_BYTES if arm=='coverage' else 0
                ok=proc.returncode==0 and proc.stdout==gold and len(proc.stderr)==expected_stderr
                info[arm]={'returncode':proc.returncode,'stdout_sha256':hashlib.sha256(proc.stdout).hexdigest(),'stderr_bytes':len(proc.stderr),'passed':ok}
                if not ok:
                    passed=False
                    (dest/(f'failure-{len(batches)}-{arm}.out.gz')).write_bytes(gzip.compress(proc.stdout))
                    (dest/(f'failure-{len(batches)}-{arm}.err.gz')).write_bytes(gzip.compress(proc.stderr))
                    if arm in ('sol','terra'):
                        witness=retain_witness(dest/('witness-'+arm),'probe',[(s,None) for _,s in rows],exes,arm)
                        if witness: native.dump(dest/('witness-'+arm)/'batch.json',witness)
                if arm=='coverage': feedback=proc.stderr
            for i,(doc,_) in enumerate(rows):
                bitmap=int.from_bytes(feedback[i*EDGE_BYTES:(i+1)*EDGE_BYTES],'little')
                if bitmap & ~observed or (bitmap not in known and len(keep)<1200):
                    keep.append(doc); known.add(bitmap)
                observed|=bitmap
            blobs={'input':data,'expected':gold,'coverage':feedback}
            for k,blob in blobs.items(): streams[k].write(blob)
            batches.append({'bytes':{k:len(x) for k,x in blobs.items()},'hashes':{k:hashlib.sha256(x).hexdigest() for k,x in blobs.items()},'arms':info})
            if not passed: break
    final={'seed':seed,'seconds_budget':seconds,'elapsed_s':round(time.monotonic()-start,3),'schedules':len(batches)*BATCH,'edge_slots':bin(observed).count('1'),'parents':len(keep),'batches':batches,'executables':{a:native.digest(exe) for a,exe in [*exes.items(),('coverage',traced)]}}
    native.dump(dest/'lane.json',final)
    print(seed,final['schedules'],'schedules',final['edge_slots'],'edge slots',flush=True)


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('run',type=Path);p.add_argument('--seconds',type=int,default=300);args=p.parse_args()
    root=args.run.resolve();dest=root/'parser-search';dest.mkdir();instrument(dest)
    native.dump(dest/'protocol.json',{p.name:native.digest(p) for p in (Path(__file__),Path(__file__).with_name('coverage.c'))})
    with ProcessPoolExecutor(max_workers=len(SEEDS)) as pool:
        tasks=[pool.submit(lane,root,seed,args.seconds) for seed in SEEDS]
        for f in tasks:f.result()

if __name__=='__main__': main()
