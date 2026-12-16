"""Measure the compiler ladder on the rehearsed host; fresh campaigns co-time it again with the draws."""
import argparse
from pathlib import Path
from suite_worker import ROOT, WORKLOADS, assess, bench, evidence, native, timing


def measure(run, name, cpu):
    work=ROOT/'workloads'/name;build=assess.verify_build(work,run);registered=native.load(run/'precision.json')
    rehearsal=native.load(run/'rehearsal/assessment.json'); bench.require(rehearsal['host']==native.host(cpu),'different rehearsal host')
    spec=build['spec'];pairs=assess.corpora(work,run,spec);dest=run/'compiler-only';dest.mkdir(exist_ok=True)
    commands={label:native.launch(run/'build'/label) for label in rehearsal['controls']}
    info={'workload':name,'controls':list(commands),'mixes':spec['mixes'],'checks':{k:{'status':'passed'} for k in commands},'host':rehearsal['host'],'seeds':bench.SEEDS,'blocks':registered['blocks'],'manifest_sha256':native.digest(run/'build/manifest.json'),'corpus_sha256':native.digest(run/'corpus-hashes.json')}
    for phase,seed in bench.SEEDS.items():
        folder=dest/phase
        if not (folder/'complete.json').exists():
            if folder.exists():folder.rename(dest/(phase+'-interrupted-'+str(__import__('time').time_ns())))
            result=timing.run_timing(commands,{mix:pairs[phase+'-'+mix] for mix in spec['mixes']},folder,blocks=registered['blocks'],seed=seed,cpu=cpu,reference_labels=tuple(commands))
            bench.require(not result['failures'],'compiler timing failed')
            assess.per_mix(result,folder/'samples.jsonl');native.dump(folder/'timing.json',result);native.dump(folder/'complete.json',{'samples_sha256':native.digest(folder/'samples.jsonl')})
        evidence.phase(run,phase,info,native.load(run/'corpus-hashes.json'),False,'compiler-only')
    native.dump(dest/'assessment.json',info)

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('name',choices=WORKLOADS);p.add_argument('run',type=Path);p.add_argument('--cpu',type=int,default=1);a=p.parse_args();measure(a.run.resolve(),a.name,a.cpu)
