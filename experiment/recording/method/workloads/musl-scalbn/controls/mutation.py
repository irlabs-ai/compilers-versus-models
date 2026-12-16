"""Recreate and test the frozen, deliberately incorrect target using the original driver."""
import argparse
from pathlib import Path
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT.parents[1]/'harness'))
import audit
import bench
import native


def run(directory):
    example = native.load(Path(__file__).with_name('mutation.json'))
    work = ROOT
    src = work/'target.c'
    text = src.read_text()
    old, new = example['original_text'], example['replacement_text']
    bench.require(text.count(old) == 1, 'source no longer matches the frozen mutation')
    spec = native.load(work/'spec.json')
    with tempfile.TemporaryDirectory(dir=directory) as tmp:
        tmp = Path(tmp)
        changed, obj, exe = tmp/'mutant.c',tmp/'mutant.o',tmp/'mutant'
        changed.write_text(text.replace(old,new))
        bench.require(native.digest(changed)==example['mutated_source_sha256'],'mutation hash mismatch')
        bench.compile_one(changed,obj,'O2',spec)
        bench.link([directory/'build/driver.o',obj],exe,spec)
        observations = {}
        for phase in ('ordinary','audit'):
            pair=native.paths(directory/'corpus',phase)
            original=audit.checked_execution(directory/'build/O0',pair,tmp)
            mutant=audit.checked_execution(exe,pair,tmp)
            bench.require(original['passed'] and mutant['status']==example['expected_mutant'][phase],f'{phase} mutation control failed')
            observations[phase]={'original':original,'mutant':mutant,'expected_sha256':native.digest(pair[1])}
        native.dump(directory/'mutation-checks.json',{'description':example['description'],'source_sha256':native.digest(src),
                    'mutated_source_sha256':native.digest(changed),'mutant_binary_sha256':native.digest(exe),'results':observations})


if __name__ == '__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--run',required=True,type=Path)
    run(p.parse_args().run.resolve())
