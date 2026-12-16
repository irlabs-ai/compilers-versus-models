"""Trace ordinary, audit and representative family inputs against final linked replacements."""
from difflib import SequenceMatcher
import gzip
import hashlib
import re
import struct
from pathlib import Path
import subprocess
from suite_worker import bench, native
import audit


def representative(name, source):
    blob=source.read_bytes(); n=struct.unpack_from('<I',blob)[0]
    if name in ('musl-scalbn','flac-restore'):
        selected=bytearray(blob); offset=8
    else:
        if name=='adler32': size=20+struct.unpack_from('<I',blob,4)[0];offset=12
        elif name=='jsmn':size=24+n;offset=20
        elif name=='bzip2':size=8+5*n;offset=4
        elif name=='webp-green':size=20+4*n;offset=16
        elif name=='mini-gmp-addmul':
            alias=struct.unpack_from('<I',blob,4)[0];size=20+8*(n+(n,0,1)[alias]);offset=8
        elif name=='csparse-dfs':
            _,edges,roots,mapped,_=struct.unpack_from('<5I',blob);size=20+4*(n+1+edges+roots+mapped*n);offset=16
        elif name=='croaring-search':
            keys=struct.unpack_from('<I',blob,4)[0];size=12+2*(n+keys);offset=8
        else:raise ValueError(name)
        if size>len(blob):raise ValueError('truncated timing record')
        selected=bytearray(blob[:size])
    struct.pack_into('<I',selected,offset,1)
    return selected


def instructions(full,symbol):
    address,size=audit.symbol(full,symbol)
    listing=audit.tool('objdump','-dzw','-M','intel','--start-address='+str(address),'--stop-address='+str(address+size),full)
    rows=[]
    for line in listing.splitlines():
        m=re.match(r'^\s*([a-f0-9]+):\s*((?:[a-f0-9]{2}\s+)+)(\S.*?)\s*$',line)
        if m:rows.append((int(m[1],16)-address,bytes.fromhex(m[2]),m[3].strip()))
    bench.require(rows and sum(len(b) for _,b,_ in rows)==size,'incomplete linked routine disassembly')
    return address,rows



def unreachable_sites(address, rows):
    """Follow direct control flow. An indirect transfer leaves reachability open."""
    pending=[0]; seen=set(); instructions={o:(b,text) for o,b,text in rows}
    while pending:
        offset=pending.pop()
        if offset in seen or offset not in instructions:continue
        seen.add(offset);raw,text=instructions[offset];words=text.split();ins=words[0]
        if ins in ('ret','retq','ud2','hlt'):continue
        if ins.startswith('j') or ins.startswith('loop') or ins in ('call','callq'):
            if len(words)<2 or not re.fullmatch('[a-f0-9]+',words[1]):return set()
            target=int(words[1],16)-address
            if target in instructions:pending.append(target)
            if ins in ('jmp','jmpq'):continue
        pending.append(offset+len(raw))
    return set(instructions)-seen


def deep_traces(run,name,label,symbol,exe,rows,changed,reached,folder):
    records={}; area=run/'candidate-audit'; deep=native.load(area/'native-summary.json')
    for key in deep['fixed']:
        if not (changed-reached):break
        suite=area/name/key; audit_record=native.load(suite/'audit.json'); executable=exe;full=Path(str(exe)+'.full')
        if audit_record['kind'] in ('probe','color'):
            executable=area/name/'probes'/label;full=executable
        address,probe_rows=instructions(full,symbol)
        if [b for _,b,_ in rows]!=[b for _,b,_ in probe_rows]:
            continue
        sub=folder/key;sub.mkdir(exist_ok=True,parents=True);pair=[]
        for role in ('input','expected'):
            desc=audit_record['memory'][role];data=gzip.decompress((suite/'memcheck'/desc['file']).read_bytes());bench.require(hashlib.sha256(data).hexdigest()==desc['sha256'],'deep trace input mismatch');f=sub/(role+'.bin');f.write_bytes(data);pair.append(f)
        rec=native.load(sub/'result.json') if (sub/'result.json').exists() else audit.instrument(executable,pair,'callgrind',sub)
        hits={pc-address for pc in audit.trace_points(sub/'profile.callgrind')}&{r[0] for r in rows} if rec['passed'] else set();reached.update(hits)
        records[key]={'passed':rec['passed'],'elf_sha256':native.digest(executable),'address':address,'input_sha256':native.digest(pair[0]),'output_sha256':native.digest(pair[1]),'elapsed_ns':rec['elapsed_ns'],'reached':sorted(hits)}
    return records


def run_traces(run,name):
    from pathlib import Path
    info=native.load(run/'comparison/assessment.json');dst=run/'traces';dst.mkdir(exist_ok=True)
    if (dst/'summary.json').exists():return
    symbol=info['symbol'];pairs={k:native.paths(run/'corpus',k) for k in ('ordinary','audit')}
    if (run/'behavior/freeze.json').is_file():
        pairs['witness'] = native.paths(run/'corpus', 'witness')
    inputs=dst/'inputs';inputs.mkdir(exist_ok=True);sources={}
    for mix in info['mixes']:
        src=run/'corpus'/('screen-'+mix+'.in');inp=inputs/(mix+'.in');out=inputs/(mix+'.out');inp.write_bytes(representative(name,src))
        for level in ('O0','O3'):
            with inp.open('rb') as f: raw=subprocess.check_output(native.launch(run/'build'/level),stdin=f,timeout=50)
            if level=='O0':out.write_bytes(raw)
            else:bench.require(raw==out.read_bytes(),'compiler trace oracle disagreement')
        sources[mix]={'source_sha256':native.digest(src),'input_sha256':native.digest(inp),'output_sha256':native.digest(out)};pairs[mix]=(inp,out)
    _,baseline=instructions(run/'build/O0.full',symbol);records={}
    for label in info['materialization']:
        check=info['checks'][label]
        if not check.get('gates',{}).get('ordinary',{}).get('passed'):continue
        exe=run/'comparison'/(label+'-candidate')/'candidate.bin';addr,rows=instructions(Path(str(exe)+'.full'),symbol)
        changes=set(); align=set(); witness=check.get('gates',{}).get('coverage',{});reached=set(witness.get('reached_offsets',[]));tests={}
        for op,_,_,lo,hi in SequenceMatcher(None,[b for _,b,_ in baseline],[b for _,b,_ in rows],autojunk=False).get_opcodes():
            if op!='equal':changes.update(o for o,_,_ in rows[lo:hi])
        for off,_,text in rows:
            if re.search(r'\bnop\b',text) or ' '.join(text.split())=='xchg ax,ax':align.add(off)
        for phase,pair in pairs.items():
            folder=dst/label/phase;folder.mkdir(parents=True,exist_ok=True)
            if (folder/'result.json').is_file():rec=native.load(folder/'result.json')
            else:rec=audit.instrument(exe,pair,'callgrind',folder)
            hits=set()
            if rec['passed']:hits={pc-addr for pc in audit.trace_points(folder/'profile.callgrind')}&{r[0] for r in rows}
            reached.update(hits);tests[phase]={'passed':rec['passed'],'reached':sorted(hits),'changed_reached':len((changes-align)&hits),'elapsed_ns':rec['elapsed_ns']}
        dead=unreachable_sites(addr,rows)
        additional=deep_traces(run,name,label,symbol,exe,rows,changes-align-dead,reached,dst/label/'deep')
        missed=(changes-align-dead)-reached
        records[label]={'elf_sha256':native.digest(exe),'changed_offsets':sorted(changes),'alignment_offsets':sorted(align),'statically_unreachable_offsets':sorted(dead),'linked_instructions':[[o,b.hex(),text] for o,b,text in rows],'additional_tests':additional,'unreached_changed_offsets':sorted(missed),'instructions':{str(o):t for o,_,t in rows if o in missed},'tests':tests,'complete':bool(changes-align) and not missed and all(x['passed'] for x in tests.values()) and all(tests[m]['changed_reached'] for m in info['mixes'])}
    native.dump(dst/'summary.json',{'workload':name,'inputs':sources,'arms':records})

if __name__=='__main__':
    import argparse
    from pathlib import Path
    cli=argparse.ArgumentParser(description=__doc__);cli.add_argument('work');cli.add_argument('run',type=Path);a=cli.parse_args();run_traces(a.run.resolve(),a.work)
