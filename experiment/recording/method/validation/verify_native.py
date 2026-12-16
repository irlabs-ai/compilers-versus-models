"""Recompute the independent native test oracles and verify every stored transcript."""
import gzip, hashlib, json, os, random, struct, sys
from pathlib import Path
import native
from run import batches, memory_rows
import audit
import cases
def require(condition, message):
    if not condition: raise ValueError(message)


def load(path): return json.loads(path.read_bytes())


def raw(folder,desc):
    filename=desc['file']; require(Path(filename).name==filename,'bad evidence name')
    data=gzip.decompress((folder/filename).read_bytes())
    require(len(data)==desc['bytes'] and hashlib.sha256(data).hexdigest()==desc['sha256'],str(folder/filename))
    return data


def check_batch(folder,batch):
    raw(folder,batch['input']); raw(folder,batch['expected'])
    require(set(batch['arms'])==set(cases.ARMS) and batch['cases']>0,'incomplete batch')
    for arm,row in batch['arms'].items():
        valid=row['returncode']==0 and not row['stderr'] and row['sha256']==batch['expected']['sha256'] and row['bytes']==batch['expected']['bytes']
        require(valid==row['passed'],f'{folder} {arm} verdict')
        if not valid:
            actual=raw(folder,row['actual']); require(len(actual)==row['bytes'] and hashlib.sha256(actual).hexdigest()==row['sha256'],'actual output')


def verify(run,w):
    root=cases.AUDIT_ROOT
    summary=load(root/'native-summary.json'); bound=load(root/'inputs.json')
    require(summary['inputs_sha256']==native.digest(root/'inputs.json') and list(cases.ARMS)==summary['arms'],'native audit identity')
    for arm in cases.ARMS:
        exe=run/'build'/arm if arm in ('O0','O3') else run/'comparison'/(arm+'-candidate')/'candidate.bin'
        obj=run/'build'/(arm+'.target.o') if arm in ('O0','O3') else exe.with_name('target.o')
        require(native.digest(exe)==native.digest(cases.ARTIFACTS/(arm+'.elf'))==bound[arm]['elf_sha256'],'changed audited ELF')
        require(native.digest(obj)==native.digest(cases.ARTIFACTS/(arm+'.o'))==bound[arm]['object_sha256'],'changed audited object')
        entry=load(root/'entrypoints.json')[w][arm];blob=exe.read_bytes();p0=struct.unpack_from('<Q',blob,32)[0];stride,count=struct.unpack_from('<HH',blob,54);segments=[]
        for i in range(count):
            tag,flags,offset,address,_,length,_,_=struct.unpack_from('<IIQQQQQQ',blob,p0+stride*i);start=entry['address']-address
            if tag==1 and flags&1 and 0<=start and start+entry['bytes']<=length:segments.append(blob[offset+start:offset+start+entry['bytes']])
        require(len(segments)==1 and hashlib.sha256(segments[0]).hexdigest()==entry['sha256'],'linked entry byte binding')
    summaries=summary['fixed']
    require(set(summaries)=={n for n,_,_ in cases.SUITES[w]},w+' suites')
    for name,kind,make in cases.SUITES[w]:
        folder=root/w/name; rec=load(folder/'audit.json'); exes=rec['executables']
        for a in cases.ARMS:
            exe=(root/w/'probes'/a if kind in ('probe','color') else cases.ARTIFACTS/(a+'.elf'))
            require(native.digest(exe)==exes[a],str(exe))
        n=0; count=0; sample=[]; sampling=random.Random(cases.SEED+1)
        for i,rows in enumerate(batches(cases.records(w,make),kind)):
            b=rec['batches'][i]; part=folder/f'{i:04}'; check_batch(part,b)
            require(raw(part,b['input'])==cases.batch_input(kind,rows) and len(rows)==b['cases'],'regenerated input')
            if rows[0][1] is not None: require(raw(part,b['expected'])==b''.join(y for _,y in rows),'regenerated oracle')
            else: require(b['arms']['O0']['passed'] and b['arms']['O3']['passed'],'parser reference disagreement')
            for j,row in enumerate(rows):
                if len(sample)<96: sample.append(row)
                else:
                    slot=sampling.randrange(n+j+1)
                    if slot<len(sample): sample[slot]=row
            last=rows[-1]; n+=len(rows); count+=1
        require(count==len(rec['batches']) and n==rec['cases'],w+' record count')
        mem=rec['memory']; sample=memory_rows(w,[*sample,last],kind)
        require(mem['cases']==len(sample) and raw(folder/'memcheck',mem['input'])==cases.batch_input(kind,sample),'Memcheck sample')
        expected=raw(folder/'memcheck',mem['expected'])
        if sample[0][1] is not None: require(expected==b''.join(y for _,y in sample),'Memcheck oracle')
        for a in cases.ARMS:
            m=mem['arms'][a]; d=folder/'memcheck'/a
            require(load(d/'result.json')==m,w+' Memcheck result')
            errors=audit.memcheck_report(d/'check.xml'); require(errors==m['errors'],w+' Memcheck XML')
            good=m['returncode']==0 and m['stdout_sha256']==mem['expected']['sha256'] and m['stdout_bytes']==mem['expected']['bytes'] and m['stderr_bytes']==0 and not errors
            require(m['passed']==good,w+' Memcheck verdict')
            require(summaries[name][a]==(good and all(b['arms'][a]['passed'] for b in rec['batches'])),w+' verdict')
        for a,witness in rec['witnesses'].items():
            check_batch(folder/('witness-'+a),witness)
            require(not witness['arms'][a]['passed'] and all(witness['arms'][c]['passed'] for c in ('O0','O3')),'unconfirmed witness')
    if w=='jsmn' and (root/'parser-search').is_dir():
        from parser_search.check_archive import verify as verify_search
        verify_search(root)
    if w=='jsmn' and root.name=='candidate-audit':
        from parser_search.search import SEEDS
        replay=load(root/'parser-replay.json')
        require(set(replay)==set(map(str,SEEDS)),'parser replay seed roster')
        for seed,records in replay.items():
            reference=run/'control-audit/parser-search'/seed/'lane.json';lane=load(reference)
            require(records['manifest_sha256']==native.digest(reference) and records['schedules']==lane['schedules'],'parser schedule binding')
            require(set(records['arms'])==set(cases.ARMS),'parser replay arm roster')
            for arm,rows in records['arms'].items():
                require(len(rows)==len(lane['batches']),'parser replay incomplete')
                for record,batch in zip(rows,lane['batches']):
                    good=record['returncode']==0 and not record['stderr'] and record['bytes']==batch['bytes']['expected'] and record['sha256']==batch['hashes']['expected']
                    require(good==record['passed'] and record['elapsed_ns']>0,'parser replay observation')
                    if not good:
                        actual=root/record['actual'];require(actual.parent==root,'invalid parser transcript name')
                        observed=gzip.decompress(actual.read_bytes());require(len(observed)==record['bytes'] and hashlib.sha256(observed).hexdigest()==record['sha256'],'parser replay mismatch bytes')
                if arm in ('O0','O3'):require(all(row['passed'] for row in rows),'parser replay compiler oracle disagreement')

if __name__=='__main__':
    verify(Path(sys.argv[1]),sys.argv[2])
