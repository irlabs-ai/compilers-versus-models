"""Replay the random choices and coverage-guided corpus selection without launching an ELF."""
from contextlib import ExitStack
import gzip
import hashlib
import random
from . import search
import native


def verify(root):
    dest=root/'parser-search'; protocol=native.load(dest/'protocol.json')
    if protocol!={k:native.digest(search.ROOT/'parser_search'/k) for k in ('search.py','coverage.c')}: raise ValueError('parser search protocol')
    totals={}
    for seed in search.SEEDS:
        lane=dest/str(seed); rec=native.load(lane/'lane.json'); rng=random.Random(seed);observed=0; patterns=set();parents=list(search.START)
        identities={a:native.digest(root/'jsmn/probes'/a) for a in search.cases.ARMS};identities['coverage']=native.digest(dest/'traced-parser')
        if identities!=rec['executables'] or seed!=rec['seed'] or rec['seconds_budget']!=300: raise ValueError('parser search identity or budget')
        passes={a:True for a in identities}
        with ExitStack() as stack:
            streams={k:stack.enter_context(gzip.open(lane/(k+'.gz'),'rb')) for k in search.STREAMS}
            for batch in rec['batches']:
                data={k:f.read(batch['bytes'][k]) for k,f in streams.items()}
                if batch['hashes']!={k:hashlib.sha256(x).hexdigest() for k,x in data.items()}: raise ValueError('parser search stream')
                rows=[search.mutate(rng,parents) for _ in range(search.BATCH)]
                if data['input']!=b''.join(row for _,row in rows): raise ValueError('mutator replay')
                if set(batch['arms'])!=set(identities): raise ValueError('missing parser participant')
                for a,obs in batch['arms'].items():
                    expected_err=search.BATCH*search.EDGE_BYTES if a=='coverage' else 0
                    ok=obs['returncode']==0 and obs['stdout_sha256']==batch['hashes']['expected'] and obs['stderr_bytes']==expected_err
                    if obs['passed']!=ok: raise ValueError('parser verdict')
                    passes[a]&=ok
                if not passes['coverage'] or not passes['O0'] or not passes['O3']: raise ValueError('unusable parser oracle or coverage')
                for i,(doc,_) in enumerate(rows):
                    feedback=data['coverage'][i*search.EDGE_BYTES:(i+1)*search.EDGE_BYTES];bitmap=int.from_bytes(feedback,'little')
                    if bitmap & ~observed or (bitmap not in patterns and len(parents)<1200):
                        parents.append(doc);patterns.add(bitmap)
                    observed|=bitmap
            if any(f.read(1) for f in streams.values()): raise ValueError('trailing parser bytes')
        if (rec['schedules']!=len(rec['batches'])*search.BATCH or bin(observed).count('1')!=rec['edge_slots'] or len(parents)!=rec['parents']
                or all(passes.values()) and rec['elapsed_s']<rec['seconds_budget']): raise ValueError('incomplete parser search')
        totals[seed]=(rec['schedules'],passes)
    controls=root/'parser-controls'; c=native.load(controls/'controls.json')
    if c['checker_sha256']!=native.digest(search.ROOT/'parser_search/controls.py') or c['source_sha256']!=native.digest(search.ROOT/'parser_search/fault.c') or set(c['faults'])!={'resume-position','unused-token'}: raise ValueError('wrong planted parser controls')
    for label,rec in c['faults'].items():
        w=rec['witness'];f=controls/(label+'-witness'); gold=gzip.decompress((f/w['expected']['file']).read_bytes());raw=gzip.decompress((f/w['input']['file']).read_bytes())
        if rec['exe_sha256']!=native.digest(controls/label) or w['cases']!=1 or len(raw)!=w['input']['bytes'] or hashlib.sha256(raw).hexdigest()!=w['input']['sha256']: raise ValueError('parser control witness')
        with gzip.open(dest/str(search.SEEDS[0])/'input.gz','rb') as stream:
            first=native.load(dest/str(search.SEEDS[0])/'lane.json')['batches'][0]; original=stream.read(first['bytes']['input'])
        import struct
        offset=0; inputs=[]
        while offset<len(original):
            size,steps,_=struct.unpack_from('<III',original,offset);end=offset+12+size+8*steps; inputs.append(original[offset:end]);offset=end
        if raw not in inputs:raise ValueError('planted witness outside search input')
        true_hash=hashlib.sha256(gold).hexdigest(); rows=w['arms'];actual=gzip.decompress((f/rows[label]['actual']['file']).read_bytes())
        if true_hash!=w['expected']['sha256'] or any(not rows[a]['passed'] or rows[a]['sha256']!=true_hash or rows[a]['returncode']!=0 or rows[a]['stderr'] for a in ('O0','O3')): raise ValueError('parser control oracle')
        if rows[label]['passed'] or rows[label]['returncode']!=0 or rows[label]['stderr'] or actual==gold or hashlib.sha256(actual).hexdigest()!=rows[label]['sha256']: raise ValueError('undetected parser control')
    return totals
