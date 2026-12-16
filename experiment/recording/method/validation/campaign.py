"""Run the additional verification on archived machine code. All native entry points require x86-64 Linux."""
import argparse
import contextlib
import gzip
import os
import platform
import re
import shutil
import struct
import subprocess
import tempfile
import time
import json
from pathlib import Path
from common import ROOT, REG, digest, native, read, require, sha, symbol_bytes, target
from binding import checked_offsets
from inputs import extra, scalar
from trace_edits import instructions
import audit
from suite_worker import assembly


def launch(exe, data, large=False, tracer=None, sites=()):
    cmd=native.launch(exe)
    if large:cmd[cmd.index('--as=268435456')]='--as='+str(large if type(large) is int else 6442450944)
    if large is True and not data[0]&128:cmd[cmd.index('--cpu=45')]='--cpu=2'
    if tracer and sites:
        end=cmd.index('--remount-ro')
        cmd[end:end]=['--proc','/proc','--ro-bind',str(tracer),'/observer']
        cmd[-1:]=['/observer',*sites]
    t=time.monotonic();p=subprocess.run(cmd,input=data,capture_output=True,timeout=55)
    hits=[];errors=[]
    for line in p.stderr.splitlines():
        if tracer and re.fullmatch(b'hit [0-9a-f]+',line):hits.append(int(line[4:],16))
        else:errors.append(line.decode(errors='replace'))
    return p.stdout,{'exit':p.returncode,'stderr':errors,'hits':hits,'seconds':time.monotonic()-t,'stdout_sha256':sha(p.stdout),'bytes':len(p.stdout)}


def save_blob(out,data):
    key=sha(data); path=out/'blobs'/(key+'.gz')
    if not path.exists():path.write_bytes(gzip.compress(data,mtime=0))
    return key


def wide_inputs():
    # Boundaries deliberately crossing the four-byte \u scan and token start/end truncation.
    for kind,back,extent in ((0,4,0),(0,5,0),(0,6,0),(0,7,0),(0,8,0),
                             (0,4,1),(0,5,1),(0,6,1),(0,7,1),
                             (0,4,8),(0,5,8),(0,6,8),(0,7,8),
                             (1,4,1),(1,5,1),(1,6,1),(1,6,8),
                             (2,1,1),(2,2,1),(2,3,0),(2,4,0),(8,9,0)):
        for mode in (0,1):yield f'wide-{kind}-{back}-{extent}-{mode}',bytes([kind,back,extent,mode])
    yield 'sentinel-cached-scalar',bytes([12,3,1,0])
    yield 'sentinel-close-end',bytes([4,3,0,0])
    yield 'sentinel-parents',bytes([11,1,0,0])
    for kind,back in ((4,1),(5,1),(2,3),(3,2)):
        yield f'sentinel-{kind}-{back}',bytes([kind,back,1,0])


def probe(run,work,arm,out,obj,alternate=None):
    src={'jsmn':ROOT/'probes/parser.c','csparse-dfs':ROOT/'probes/dfs.c','flac-restore':ROOT/'flac_alignment/probe.c'}[work]
    if alternate:src=ROOT/'probes'/alternate
    dest=out/(arm+('.wide' if alternate else '')+'.probe');subprocess.run(['gcc','-std=gnu11','-O2','-fPIE','-I',REG/'workloads'/work/'upstream',*assembly.LDFLAGS,src,obj,'-o',dest],check=True)
    return dest


def check_work(run,work,out,tracer,arms=None):
    out.mkdir();(out/'blobs').mkdir(); traces=read(run/'traces/summary.json')['arms']; sym=read(REG/'workloads'/work/'spec.json')['symbol']; arms=['O0','O3',*(arms or sorted(traces))]
    info={'workload':work,'arms':{},'fixtures':{}};sources={}; site_sets={}
    for arm in arms:
        exe,full,obj=target(run,arm);addr,code=symbol_bytes(full,sym,exe);base,rows=instructions(full,sym);require(base==addr,'symbol address');gaps=set(traces[arm]['unreached_changed_offsets']) if arm in traces else set();site_sets[arm]=gaps
        
        info['arms'][arm]={'elf':digest(exe),'object':digest(obj),'symbol':sym,'address':addr,'text':sha(code),'lanes':{},'initial_gaps':sorted(gaps)}
        # Observe the entry point on controls and previously complete arms as a positive trace control.
        sites={o:b[0] for o,b,_ in rows if o in gaps|{0}};sources[arm]=(exe,addr,sites,True)
    def lane(key,data,expected,selected,large=False):
        gold=None;rows={};first=True
        for arm in arms:
            exe,addr,sites,bound=selected[arm];actual,rec=launch(exe,data,large)
            if first:
                gold=actual if expected is None else expected;first=False
            rec['passed']=rec['exit']==0 and not rec['stderr'] and actual==gold
            if arm in ('O0','O3') and not rec['passed']:
                if work=='jsmn' and key.startswith(('wide-','sentinel-')):
                    info.setdefault('excluded_controls',{})[key]={'arm':arm,'observation':rec,'input':save_blob(out,data)}
                    for previous in arms:info['arms'][previous]['lanes'].pop(key,None)
                    return
                raise ValueError(f'{work}/{arm}/{key} control {rec}')
            # Only confirmed, reproducible native mismatches get a defect verdict.
            if not rec['passed'] and rec['exit']==0 and not rec['stderr'] and bound:
                again,check=launch(exe,data,large)
                rec['confirmed']=again==actual and check['exit']==0 and not check['stderr'] and actual!=gold
                rec['repeat']=check;save_blob(out,actual)
                if work=='jsmn' and key.startswith(('wide-','sentinel-')) and rec['confirmed']:
                    prior=info['arms'][arm].get('full_witness')
                    rec['confirmed']=False
                    if not prior:
                        full=bytes([data[0]|128])+data[1:];checks={}
                        for label in ('O0','O3',arm):
                            b,r=launch(selected[label][0],full,True);save_blob(out,b);checks[label]=r
                        if all(r['exit']==0 and not r['stderr'] for r in checks.values()) and checks['O0']['stdout_sha256']==checks['O3']['stdout_sha256']==sha(gold) and checks[arm]['stdout_sha256']==sha(actual):
                            rec['confirmed']=True;info['arms'][arm]['full_witness']={'lane':key,'input':save_blob(out,full),'runs':checks}

            if bound and rec['passed'] and sites and key!='ordinary':
                arguments=[f'{addr+o:x}={b:02x}' for o,b in sorted(sites.items())]
                observed,tr=launch(exe,data,large,tracer,arguments)
                require(tr['exit']==0 and not tr['stderr'] and observed==actual, f'native observer changed {work}/{arm}/{key}: {tr}')
                offsets=[pc-addr for pc in tr['hits']];require(set(offsets)<=sites.keys() and len(offsets)==len(set(offsets)),'unrequested instruction')
                rec['trace']=tr;rec['offsets']=sorted(offsets)
                # Keep measuring every native output after the last uncovered site has been observed.
                for o in offsets:sites.pop(o)
            info['arms'][arm]['lanes'][key]=rec
        info['fixtures'][key]={'input':save_blob(out,data),'expected':save_blob(out,gold)}
        # A later diagnostic or proof interruption must not erase a confirmed native witness.
        if (run/'behavior/freeze.json').exists() and any(info['arms'][a]['lanes'][key].get('confirmed') for a in arms):
            partial = {**info, 'fixtures': {key: info['fixtures'][key]},
                       'arms': {a: {**row, 'lanes': {key: row['lanes'][key]}} for a,row in info['arms'].items()}}
            native.dump(out/('confirmed-'+key+'.json'), partial)
    lane('ordinary',(run/'corpus/ordinary.in').read_bytes(),(run/'corpus/ordinary.out').read_bytes(),sources)
    if work=='musl-scalbn':
        for k,d,g in scalar(run):
            lane(k,d,g,sources)
            if k=='rounding-witness':
                mutant=out/'flag-control';subprocess.run(['gcc','-O2',*assembly.LDFLAGS,run/'build/driver.o',run/'build/O3.target.o',ROOT/'probes/flag_fault.c','-Wl,--wrap=bench_scalbn','-o',mutant],check=True)
                data,test=launch(mutant,d);again,repeat=launch(mutant,d)
                require(test['exit']==repeat['exit']==0 and not test['stderr'] and not repeat['stderr'] and data==again and len(data)==12 and data[:8]==g[:8] and data[8:]!=g[8:],'failed to detect rounding-flag control')
                info['flag_control']={'elf':digest(mutant),'output':save_blob(out,data),'run':test,'repeat':repeat}
        for name in ('ordinary','audit'):
            each={a:(exe,addr,{0:symbol_bytes(target(run,a)[1],sym)[1][0]},bound) for a,(exe,addr,_,bound) in sources.items()}
            lane('native-'+name,(run/'corpus'/(name+'.in')).read_bytes(),(run/'corpus'/(name+'.out')).read_bytes(),each)
    for k,d,g in extra(work):lane(k,d,g,sources)
    if work in ('jsmn','flac-restore','csparse-dfs'):
        direct={}
        for arm in arms:
            exe,full,obj=target(run,arm);p=probe(run,work,arm,out,obj);addr,code=symbol_bytes(p,sym);row=info['arms'][arm];bound=False;rels=[]
            try:
                _,rels=checked_offsets(obj,full,p,sym);bound=True
            except (ValueError,KeyError) as exc:
                row['binding_diagnostic']=str(exc)
            row['probe']={'elf':digest(p),'text':sha(code),'address':addr,'relocations':rels,'bound':bound}; direct[arm]=(p,addr,sources[arm][2].copy(),bound)
        if work=='jsmn':
            from parser_search.trace_restarts import sample
            restarts={}
            for arm in arms:
                exe,full,obj=target(run,arm);p=run/'candidate-audit/jsmn/probes'/arm;base,body=symbol_bytes(p,sym);bound=False;rels=[]
                try:_,rels=checked_offsets(obj,full,p,sym);bound=True
                except (KeyError,ValueError):pass
                info['arms'][arm]['restart_probe']={'elf':digest(p),'address':base,'text':sha(body),'bound':bound,'relocations':rels}
                restarts[arm]=(p,base,sources[arm][2].copy(),bound)
            for seed in (11939,28771,42187):
                indices,streams=sample(run/'control-audit/parser-search'/str(seed));lane('restarts-'+str(seed),streams['input'],streams['expected'],restarts)
            # Validate the accelerated whitespace prefix with actual full-prefix calls to the reference.
            checks={}
            for mode in (0,1):
                data=bytes([10,12,0,mode]);ref=None
                for arm in ('O0','O3'):
                    actual,rec=launch(direct[arm][0],data,48<<30);require(rec['exit']==0 and not rec['stderr'] and (ref is None or ref==actual),'full prefix calibration');ref=actual;checks[f'{arm}-{mode}']=dict(rec,input=save_blob(out,data),output=save_blob(out,actual))
            info['prefix_checks']=checks
            for k,d in wide_inputs():lane(k,d,None,direct,True)
            # Require a genuine restart after a native traversal of the entire prefix for
            # every high-position site used to change a verdict. Share GCC replays per fixture.
            gold_full={}
            for arm in arms[2:]:
                record=info['arms'][arm];already={i for k,r in record['lanes'].items() if k.startswith('restarts-') or k=='sentinel-parents' for i in r.get('offsets',[])}
                for k,d in wide_inputs():
                    rec=record['lanes'].get(k,{});want=sorted(set(rec.get('offsets',[])) & site_sets[arm] - already)
                    if not want or k=='sentinel-parents':continue
                    full=bytes([d[0]|128])+d[1:];gold=info['fixtures'][k]['expected']
                    if k not in gold_full:
                        gold_full[k]={}
                        for control in ('O0','O3'):
                            data,rr=launch(direct[control][0],full,True);save_blob(out,data);gold_full[k][control]=rr
                    exe,base,_,_=direct[arm];symaddr,code=symbol_bytes(exe,sym);require(base==symaddr,'wide probe entry')
                    args=[f'{base+i:x}={code[i]:02x}' for i in want]
                    actual,rr=launch(exe,full,True);observed,tr=launch(exe,full,True,tracer,args)
                    save_blob(out,actual);save_blob(out,observed)
                    passed=all(r['exit']==0 and not r['stderr'] and r['stdout_sha256']==gold for r in (*gold_full[k].values(),rr,tr))
                    rec['full_trace']={'input':save_blob(out,full),'controls':gold_full[k],'run':rr,'trace':tr,'requested':want,'passed':passed,'offsets':sorted(pc-base for pc in tr['hits']) if passed else []}
                    already.update(rec['full_trace']['offsets'])
        elif work=='csparse-dfs':
            lane('marked-root',b'',None,direct)
            for arm in arms:
                exe,full,obj=target(run,arm);p=probe(run,work,arm,out,obj,'dfs64.c');addr,code=symbol_bytes(p,sym)
                _,rels=checked_offsets(obj,full,p,sym)
                info['arms'][arm]['wide_probe']={'elf':digest(p),'address':addr,'text':sha(code),'relocations':rels,'bound':True}
                direct[arm]=(p,addr,direct[arm][2],True)
            lane('wide-columns',b'',None,direct,48<<30)
        else:lane('alignments',b'',b'1520 alignment cases passed\n',direct)
    native.dump(out/'observations.json',info)
    print(work,[(a,sum(bool(x.get('confirmed')) for x in r['lanes'].values())) for a,r in info['arms'].items()],flush=True)


