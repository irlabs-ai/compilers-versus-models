"""Retrospective native audit. Each case is sent to both original GCC builds and both model artifacts."""
import argparse
from concurrent.futures import ProcessPoolExecutor
from datetime import datetime, timezone
import gzip
import hashlib
import json
import os
from pathlib import Path
import platform
import random
import subprocess
import tempfile
import time

import audit
import cases
import native

ROOT = cases.ROOT


def digest(data):
    return hashlib.sha256(data).hexdigest()


def archive(folder, name, data):
    path=folder/(name+'.gz')
    path.write_bytes(gzip.compress(data, compresslevel=5, mtime=0))
    return {'file':path.name,'bytes':len(data),'sha256':digest(data)}


def batches(records,kind):
    group=[]; size=0
    for raw,gold in records:
        if kind=='color':
            yield [(raw,gold)]
            continue
        # Limit differential transcripts too, including the stateful parser which emits token arrays.
        weight=len(raw)+(len(gold) if gold is not None else len(raw)*100)
        if group and (len(group)>=8000 or size+weight>4*1024*1024):
            yield group
            group=[]; size=0
        group.append((raw,gold)); size+=weight
    if group: yield group


def execute(exe, data):
    with tempfile.TemporaryFile() as stdout, tempfile.TemporaryFile() as stderr:
        start=time.monotonic_ns()
        try:
            proc=subprocess.run(native.launch(exe),input=data,stdout=stdout,stderr=stderr,timeout=50)
            rc=proc.returncode
        except subprocess.TimeoutExpired:
            rc='timeout'
        elapsed=time.monotonic_ns()-start
        stdout.seek(0); stderr.seek(0)
        output=stdout.read(); diagnostic=stderr.read(4096)
    return output,{'returncode':rc,'stderr':diagnostic.decode('utf-8',errors='replace'),
                   'elapsed_ns':elapsed,'bytes':len(output),'sha256':digest(output)}


def check_batch(folder,kind,rows,exes):
    folder.mkdir()
    data=cases.batch_input(kind,rows)
    record={'cases':len(rows),'input':archive(folder,'input',data),'arms':{}}
    if kind!='probe' or rows[0][1] is not None:
        expected=b''.join(y for _,y in rows)
        record['oracle']='independent'
    else:
        expected=None
        record['oracle']='GCC O0 with O3 cross-check'
    for arm,exe in exes.items():
        output,obs=execute(exe,data)
        if expected is None:
            if arm!='O0' or obs['returncode']!=0 or obs['stderr']: raise RuntimeError(f'cannot obtain reference transcript: {obs}')
            expected=output
        obs['passed']=obs['returncode']==0 and not obs['stderr'] and output==expected
        if not obs['passed']: obs['actual']=archive(folder,arm,output)
        record['arms'][arm]=obs
    record['expected']=archive(folder,'expected',expected)
    return record


def retain_witness(folder,kind,rows,exes,arm):
    """Bisect a reproducible failing batch down to a single independent call/sequence where possible."""
    def mismatch(subset):
        data=cases.batch_input(kind,subset)
        actual,observed=execute(exes[arm],data)
        refs=[execute(exes[a],data) for a in ('O0','O3')]
        if any(r['returncode']!=0 or r['stderr'] for _,r in refs) or refs[0][0]!=refs[1][0]: return False
        if subset[0][1] is not None and b''.join(y for _,y in subset)!=refs[0][0]: return False
        return observed['returncode']!=0 or bool(observed['stderr']) or actual!=refs[0][0]
    if not mismatch(rows): return None
    while len(rows)>1:
        mid=len(rows)//2
        if mismatch(rows[:mid]): rows=rows[:mid]
        elif mismatch(rows[mid:]): rows=rows[mid:]
        else: break
    return check_batch(folder,kind,rows,exes)


def memory_rows(work,selection,kind):
    if kind=='color':
        return [cases.color_shard(0,selection[0][0][4],4)]
    if work=='musl-scalbn':
        # Memcheck on this platform omits native sticky FP flags. Select exact normal products.
        o=cases.oracle(work)
        return [(raw,gold) for raw,gold in ((r.to_bytes(8,'little')+n.to_bytes(4,'little',signed=True)+bytes(4),
                  o.oracle(r,n)[0].to_bytes(8,'little')+bytes.fromhex('801f0000')) for r in
                  (0x3ff0000000000000,0xbff8000000000000,0x4010000000000001) for n in (-12,0,17))]
    return selection


def memcheck(folder, rows,kind,exes):
    folder.mkdir()
    data=cases.batch_input(kind,rows)
    gold=b''.join(y for _,y in rows) if rows[0][1] is not None else execute(exes['O0'],data)[0]
    rec={'cases':len(rows),'input':archive(folder,'input',data),'expected':archive(folder,'expected',gold),'arms':{}}
    with tempfile.TemporaryDirectory(dir=folder) as scratch:
        inp=Path(scratch)/'input'; exp=Path(scratch)/'expected'; inp.write_bytes(data); exp.write_bytes(gold)
        for arm,exe in exes.items():
            d=folder/arm; d.mkdir()
            rec['arms'][arm]=audit.instrument(exe,(inp,exp),'memcheck',d)
    return rec


def executables(work,folder):
    artifacts=cases.ARTIFACTS
    result={'elf':{a:artifacts/(a+'.elf') for a in cases.ARMS}}
    probe=ROOT/'workloads'/work/'probe.c'
    if probe.is_file():
        build=folder/'probes'; build.mkdir(); result['probe']={}
        for arm in cases.ARMS:
            proc=subprocess.run(['gcc','-O2','-std=gnu11','-fPIE','-pie','-fstack-protector-strong',
                '-I',str(probe.parent/'upstream'),str(probe),str(artifacts/(arm+'.o')),
                '-Wl,-z,relro,-z,now,-z,noexecstack,--build-id=none','-o',str(build/arm)],capture_output=True,text=True)
            if proc.returncode: raise RuntimeError(proc.stderr)
            result['probe'][arm]=build/arm
    return result


def run_work(work,folder):
    folder.mkdir(); exes=executables(work,folder); result={}
    for name,kind,make in cases.SUITES[work]:
        suite=folder/name; suite.mkdir()
        targets=exes['probe' if kind in ('probe','color') else 'elf']
        record={'kind':kind,'batches':[],'witnesses':{},'executables':{a:native.digest(v) for a,v in targets.items()}}
        sample=[]; total=0; sampling=random.Random(cases.SEED+1)
        for i,rows in enumerate(batches(cases.records(work,make),kind)):
            location=suite/f'{i:04}'
            batch=check_batch(location,kind,rows,targets)
            record['batches'].append(batch)
            # Fixed-seed reservoir across the complete corpus, plus the final boundary case.
            for k,row in enumerate(rows):
                if len(sample)<96: sample.append(row)
                else:
                    slot=sampling.randrange(total+k+1)
                    if slot<len(sample): sample[slot]=row
            total+=len(rows)
            for arm in cases.ARMS[2:]:
                if not batch['arms'][arm]['passed'] and arm not in record['witnesses'] and all(batch['arms'][a]['passed'] for a in ('O0','O3')):
                    witness=retain_witness(suite/('witness-'+arm),kind,rows,targets,arm)
                    if witness: record['witnesses'][arm]=witness
        if not total: raise ValueError('empty domain')
        rows=memory_rows(work,[*sample,rows[-1]],kind)
        record['memory']=memcheck(suite/'memcheck',rows,kind,targets)
        record['cases']=total
        native.dump(suite/'audit.json',record)
        result[name]={a:all(batch['arms'][a]['passed'] for batch in record['batches']) and
                        record['memory']['arms'][a]['passed'] for a in cases.ARMS}
        print(work,name,total,result[name],flush=True)

    return result


