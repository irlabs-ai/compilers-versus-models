"""Bind deep native and proof checks to the fresh compiler and candidate objects."""
import argparse
import datetime
import gzip
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import time

import native


def stage(run, work, arms, root):
    artifacts = root/'artifacts'
    artifacts.mkdir(exist_ok=True)
    inputs = {}
    entries = {}
    for arm in arms:
        if arm in ('O0','O3'):
            exe = run/'build'/arm
            obj = run/'build'/(arm+'.target.o')
        else:
            candidate = run/'comparison'/(arm+'-candidate')
            exe, obj = candidate/'candidate.bin',candidate/'target.o'
        for suffix, src in (('.elf',exe),('.o',obj)):
            dest=artifacts/(arm+suffix)
            if not dest.exists(): shutil.copy2(src,dest)
            if native.digest(dest)!=native.digest(src): raise ValueError(f'changed audit input {arm}')
        inputs[arm]={'elf_sha256':native.digest(exe),'object_sha256':native.digest(obj)}
        symbol=native.load(run/'build/manifest.json')['symbol']
        listing=subprocess.check_output(['nm','-S','--defined-only',str(exe)+'.full'],text=True)
        match=[l.split() for l in listing.splitlines() if l.split()[-1:]==[symbol]]
        if len(match)!=1: raise ValueError('ambiguous entry point')
        addr,size=[int(n,16) for n in match[0][:2]]
        # Translate the linked virtual address through its own ELF64 load segment.
        blob=exe.read_bytes(); off=struct.unpack_from('<Q',blob,32)[0]; stride,count=struct.unpack_from('<HH',blob,54)
        ranges=[]
        for i in range(count):
            tag,flags,pos,va,_,filesz,_,_=struct.unpack_from('<IIQQQQQQ',blob,off+stride*i)
            if tag==1 and flags&1 and va<=addr and addr+size<=va+filesz:ranges.append(blob[pos+addr-va:pos+addr-va+size])
        if len(ranges)!=1:raise ValueError('linked text outside executable segment')
        entries[arm]={'address':addr,'bytes':size,'sha256':hashlib.sha256(ranges[0]).hexdigest()}
    native.dump(root/'inputs.json',inputs);native.dump(root/'entrypoints.json',{work:entries})


def parser_replay(run, root, arms):
    from parser_search.search import SEEDS
    from run import execute
    source=run/'control-audit/parser-search'
    results={}
    for seed in SEEDS:
        lane=source/str(seed); manifest=native.load(lane/'lane.json'); result={a:[] for a in arms}
        with gzip.open(lane/'input.gz','rb') as inp,gzip.open(lane/'expected.gz','rb') as gold:
            for i,b in enumerate(manifest['batches']):
                data,expected=inp.read(b['bytes']['input']),gold.read(b['bytes']['expected'])
                if any(hashlib.sha256(v).hexdigest()!=b['hashes'][k] for v,k in [(data,'input'),(expected,'expected')]): raise ValueError('changed parser schedule')
                for a in arms:
                    exe=root/'jsmn/probes'/a
                    observed,record=execute(exe,data)
                    record['passed']=record['returncode']==0 and not record['stderr'] and observed==expected
                    if not record['passed']:
                        path=root/f'parser-{seed}-{i}-{a}.gz';path.write_bytes(gzip.compress(observed,mtime=0));record['actual']=path.name
                    result[a].append(record)
            if inp.read(1) or gold.read(1): raise ValueError('unconsumed parser corpus')
        results[str(seed)]={'schedules':manifest['schedules'],'manifest_sha256':native.digest(lane/'lane.json'),'arms':result}
    native.dump(root/'parser-replay.json',results)


def negative_control(work,root):
    import angr
    import symbolic
    import z3
    from proofs.crosscheck import solve
    if work=='musl-scalbn':
        # A deliberately false postcondition on the actual normal-scaling fast path of a test fixture.
        args=['gcc','-nostdlib','-Wl,-e,scale','-pie','-o',str(root/'scale-control'),str(Path(__file__).with_name('scale-control.s'))]
        subprocess.run(args,check=True)
        proj=angr.Project(str(root/'scale-control'),auto_load_libs=False)
        sym=proj.loader.main_object.get_symbol('scale'); code=proj.loader.memory.load(sym.rebased_addr,sym.size)
        from proofs import normal_scale
        rec=normal_scale.check_arm(root/'scale-control',{'address':sym.linked_addr,'bytes':sym.size,'sha256':hashlib.sha256(code).hexdigest()},root)
        if any(rec['claim'][k]!='unsat' or rec['control'][k]!='sat' for k in ('z3','cvc5')):raise ValueError('normal-scale control failed')
        native.dump(root/'false-postcondition.json',rec);return
    meta=native.load(root/'entrypoints.json')[work]['O3']; elf=root/'artifacts/O3.elf'; proj=angr.Project(str(elf),auto_load_libs=False)
    obj=proj.loader.main_object;entry=obj.mapped_base+meta['address']-obj.linked_base;proj._audit_text_bytes=meta['bytes']
    shape={'croaring-search':(1,0,True),'mini-gmp-addmul':(1,0,None),'webp-green':(1,0)}[work]
    record=symbolic.measure(work,'O3',proj,entry,shape,root,negative=True)
    if record['answer']!='sat':raise ValueError('failed to detect false postcondition')
    native.dump(root/'false-postcondition.json',{'elf_sha256':native.digest(elf),**record})


def run_stage(run, work, mode):
    root=run/('control-audit' if mode=='controls' else 'candidate-audit')
    root.mkdir(exist_ok=True)
    if (root/'native-summary.json').exists():return
    arms=['O0','O3']
    if mode=='candidates':
        info=native.load(run/'comparison/assessment.json')
        arms.extend(a for a in info['materialization'] if info['checks'][a].get('gates',{}).get('ordinary',{}).get('passed'))
    os.environ.update(BENCH_ARMS=','.join(arms),BENCH_AUDIT_ROOT=str(root))
    import cases
    from run import run_work
    stage(run,work,arms,root)
    start=time.time(); dest=root/work
    if (root/'fixed.json').exists(): fixed=native.load(root/'fixed.json')
    else:
        if dest.exists():dest.rename(root/(work+'-interrupted-'+str(time.time_ns())))
        fixed=run_work(work,dest);native.dump(root/'fixed.json',fixed)
    if not all(all(arms_ok[c] for c in ('O0','O3')) for arms_ok in fixed.values()):raise ValueError('GCC controls disagree on deep native corpus')
    if work=='jsmn':
        if mode=='controls':
            for folder,script,marker in [('parser-search','search.py','lane.json'),('parser-controls','controls.py','controls.json')]:
                out=root/folder
                complete=(all((out/str(s)/marker).is_file() for s in (11939,28771,42187)) if folder=='parser-search' else (out/marker).is_file())
                if complete:continue
                if out.exists():out.rename(root/(folder+'-interrupted-'+str(time.time_ns())))
                subprocess.run([sys.executable,'-B',Path(__file__).parent/'parser_search'/script,root],check=True)
            for s in (11939,28771,42187):
                lane=native.load(root/'parser-search'/str(s)/'lane.json')
                if lane['elapsed_s']<300 or not all(obs['passed'] for batch in lane['batches'] for obs in batch['arms'].values()): raise ValueError('parser control lane incomplete')
        else:parser_replay(run,root,arms)
    if mode=='controls' and work in ('musl-scalbn','croaring-search','mini-gmp-addmul','webp-green'):
        negative_control(work,root)
    native.dump(root/'native-summary.json',{'workload':work,'arms':arms,'fixed':fixed,'started_epoch':start,'ended_epoch':time.time(),'inputs_sha256':native.digest(root/'inputs.json')})

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('mode',choices=['controls','candidates']);p.add_argument('work');p.add_argument('run',type=Path);a=p.parse_args();run_stage(a.run.resolve(),a.work,a.mode)
