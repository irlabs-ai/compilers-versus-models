"""Build compiler controls and establish timing precision before any paid submission."""
import json
import os
from pathlib import Path
import subprocess
import sys
from suite_worker import ROOT, WORKLOADS, bench, evidence, native


def preflight(run, name, cpu):
    spec = native.load(ROOT/'register.json')
    run = run.resolve()
    run.mkdir(parents=True, exist_ok=True)
    def worker(action):
        env = {k: v for k, v in os.environ.items() if k not in ('OPENAI_API_KEY','OPENAI_PROJECT_ID')}
        env['BENCH_COMMAND_LOG'] = str(run/'commands.jsonl')
        subprocess.run([sys.executable,'-B',ROOT/'suite_worker.py',action,'--cpu',str(cpu),'--workload',name,'--run',run],env=env,check=True)
    if not (run/'design.json').exists():
        native.dump(run/'design.json', {'blocks':spec['block_choices'][0], 'registration_sha256':native.digest(ROOT/'register.json')})
    worker('build')
    for n in spec['block_choices']:
        previous = run/f'rehearsal-{n}'
        if previous.is_dir(): continue
        design = native.load(run/'design.json')
        bench.require(design['registration_sha256'] == native.digest(ROOT/'register.json'), 'changed registration')
        if design['blocks'] != n:
            bench.require(not (run/'rehearsal').exists(),'existing rehearsal has different design')
            design['blocks'] = n
            native.dump(run/'design.json',design)
        worker('rehearse')
        intervals = {p:native.load(run/'rehearsal'/p/'timing.json')['speedups']['A']['B']['ci95'] for p in bench.SEEDS}
        if all(1/1.02 <= lo <= hi <= 1.02 for lo,hi in intervals.values()): break
        (run/'rehearsal').rename(previous)
    else: raise ValueError('A/A precision limit reached')
    work=ROOT/'workloads'/name
    mutation=run/'mutation-checks.json'
    if not mutation.exists():
        args = ['--run',run] if name in ('flac-restore','musl-scalbn') else ['--corpus',run/'corpus','--out',mutation]
        subprocess.run([sys.executable,'-B',work/'controls/mutation.py',*args],check=True)
    evidence.verify_mutation(work,run)
    native.dump(run/'precision.json',{'blocks':n,'intervals':intervals,'register_sha256':native.digest(ROOT/'register.json'),'corpus_sha256':native.digest(run/'corpus-hashes.json'),'manifest_sha256':native.digest(run/'build/manifest.json')})
    print(name, n, intervals,flush=True)

if __name__=='__main__':
    import argparse
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('name',choices=WORKLOADS);p.add_argument('run',type=Path);p.add_argument('--cpu',type=int,default=1)
    a=p.parse_args();preflight(a.run,a.name,a.cpu)
