"""Link one frozen DFS target object at a time to four invalid-argument probes."""
import argparse
from pathlib import Path
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT.parents[1]/'harness'))
import native
import assess
import bench
import timing
import assembly as gas
import audit


CASES = {'null_graph':'g', 'triplet_graph':'t', 'null_xi':'x', 'null_pstack':'s'}


def run(folder):
    work = ROOT
    build = assess.verify_build(work, folder)
    primary = native.load(folder/'comparison/assessment.json')
    dest = folder/'invalid-api'
    gas.fresh(dest)
    source = Path(__file__).with_name('invalid.c')
    targets = {n:folder/'build'/(n+'.target.o') for n in primary['controls']}
    for name, original in primary['materialization'].items():
        obj = folder/'comparison'/(name+'-candidate')/'target.o'
        bench.require(native.digest(obj) == original['object_sha256'], 'changed model object')
        targets[name] = obj
    report = {'primary_assessment_sha256':native.digest(folder/'comparison/assessment.json'),
              'source_sha256':native.digest(source),'script_sha256':native.digest(Path(__file__)),
              'oracle':'return -1 and preserve stack/column/edge sentinels for each invalid argument',
              'cases':CASES,'checks':{}}
    with tempfile.TemporaryDirectory(dir=dest) as tmp:
        scratch = Path(tmp)
        fixed = scratch/'probe.o'
        gas.run(['gcc',*bench.FLAGS,'-O2','-I',work/'upstream','-c',source,'-o',fixed])
        for name,obj in targets.items():
            exe = scratch/name
            bench.link([fixed,obj],exe,build['spec'])
            stages = {}
            for label, key in CASES.items():
                src, expected = scratch/'probe.in', scratch/'probe.out'
                src.write_bytes(key.encode())
                expected.write_text('-1 23 47 0 0 0 '+('0' if key=='t' else '-1')+'\n')
                stages[label] = audit.checked_execution(exe,(src,expected),scratch)
            report['checks'][name] = {'passed':all(x['passed'] for x in stages.values()),'cases':stages,
                                      'target_sha256':native.digest(obj),'probe_binary_sha256':native.digest(exe)}
            if name in primary['controls']:
                bench.require(report['checks'][name]['passed'],'compiler failed an API probe')
    native.dump(dest/'checks.json',report)
    print({n:v['passed'] for n,v in report['checks'].items()})


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--run',type=Path,required=True)
    parser.add_argument('--cpu',type=int,default=1)
    args = parser.parse_args()
    with timing._pinned(args.cpu):
        run(args.run.resolve())
