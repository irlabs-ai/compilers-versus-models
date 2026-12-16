"""Trace a fixed, evenly spaced sample from each already-frozen incremental parser lane."""
import argparse
import gzip
import hashlib
from pathlib import Path
import sys
import tempfile

PACKAGE=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(PACKAGE))
from suite_worker import native
from trace_edits import instructions
import audit


def sample(lane):
    record=native.load(lane/'lane.json');rows=record['batches'];indices={i*(len(rows)-1)//63 for i in range(64)}
    payloads={}
    for key in ('input','expected'):
        data=bytearray()
        with gzip.open(lane/(key+'.gz'),'rb') as stream:
            for i,row in enumerate(rows):
                chunk=stream.read(row['bytes'][key])
                if i in indices:
                    if hashlib.sha256(chunk).hexdigest()!=row['hashes'][key]:raise ValueError('changed parser batch')
                    data.extend(chunk)
            if stream.read(1):raise ValueError('unconsumed parser lane')
        payloads[key]=bytes(data)
    return sorted(indices),payloads


def trace(run,out):
    out.mkdir(exist_ok=False,parents=True)
    original=native.load(run/'traces/summary.json')['arms'];audit_root=run/'candidate-audit';arms=native.load(audit_root/'native-summary.json')['arms']
    report={'scope':'post hoc coverage, excluded from original qualification','batches_per_lane':64,'schedules_per_batch':64,'lanes':{},'arms':{}}
    seen={a:set() for a in original}
    for seed in (11939,28771,42187):
        indices,payloads=sample(run/'control-audit/parser-search'/str(seed));records={};report['lanes'][str(seed)]={'indices':indices,'arms':records,'hashes':{k:hashlib.sha256(v).hexdigest() for k,v in payloads.items()}}
        with tempfile.TemporaryDirectory() as tmp:
            pair=tuple(Path(tmp)/k for k in ('input','expected'))
            for p in pair:p.write_bytes(payloads[p.name])
            for arm in arms:
                exe=audit_root/'jsmn/probes'/arm;folder=out/str(seed)/arm;folder.mkdir(parents=True);result=audit.instrument(exe,pair,'callgrind',folder);base,rows=instructions(exe,'jsmn_parse')
                row={'passed':result['passed'],'exe_sha256':native.digest(exe),'address':base,'elapsed_ns':result['elapsed_ns']}
                if arm in original:
                    old=original[arm];raw=b''.join(b for _,b,_ in rows);identity=raw==b''.join(bytes.fromhex(b) for _,b,_ in old['linked_instructions'])
                    hits={pc-base for pc in audit.trace_points(folder/'profile.callgrind')} if result['passed'] and identity else set();new=hits&set(old['unreached_changed_offsets']);seen[arm].update(new);row.update(identical_linked_text=identity,previously_missed_now_seen=sorted(new))
                records[arm]=row
            if not all(records[a]['passed'] for a in ('O0','O3')):raise ValueError('instrumented compiler parser transcript changed')
    for arm,v in original.items():
        gaps=set(v['unreached_changed_offsets']);report['arms'][arm]={'before':sorted(gaps),'after':sorted(gaps-seen[arm])}
    native.dump(out/'summary.json',report)


if __name__=='__main__':
    cli=argparse.ArgumentParser(description=__doc__);cli.add_argument('run',type=Path);cli.add_argument('out',type=Path);a=cli.parse_args();trace(a.run.resolve(),a.out.resolve())
