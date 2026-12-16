"""Check every allowable array offset for representative sizes across operand patterns."""
import argparse
from pathlib import Path
import random
import struct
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


SIZES = [1,2,3,4,5,7,8,9,15,16,17,31,32,33,63,64,65,127,128,129]
SEED = 0xC01A790


def corpus(folder):
    rng = random.Random(SEED)
    mask = (1 << 64)-1
    records = 0
    src, expected = folder/'cases.in', folder/'cases.out'
    with src.open('wb') as inp, expected.open('wb') as gold:
        for n in SIZES:
            for offset in range(n+1):
                for pattern in range(3):
                    if pattern == 0:
                        k, limbs = mask, [mask]*(n+offset)
                    elif pattern == 1:
                        k, limbs = 1 << 63, [0 if i%3 else mask-i for i in range(n+offset)]
                    else:
                        k, limbs = rng.getrandbits(64), [rng.getrandbits(64) for _ in range(n+offset)]
                    old = struct.pack(f'<{len(limbs)}Q', *limbs)
                    integer = int.from_bytes(old[:8*n],'little') + k*int.from_bytes(old[8*offset:],'little')
                    high, low = divmod(integer,1 << (64*n))
                    inp.write(struct.pack('<IIQ', n, offset, k)+old)
                    gold.write(struct.pack('<Q',high) + low.to_bytes(8*n,'little') + old[8*n:])
                    records += 1
    return (src,expected),records


def run(folder):
    work = ROOT
    build = assess.verify_build(work, folder)
    primary = native.load(folder/'comparison/assessment.json')
    dest = folder/'overlap-api'
    gas.fresh(dest)
    source = Path(__file__).with_name('overlap.c')
    targets = {n:folder/'build'/(n+'.target.o') for n in primary['controls']}
    for name, original in primary['materialization'].items():
        obj = folder/'comparison'/(name+'-candidate')/'target.o'
        bench.require(native.digest(obj) == original['object_sha256'], 'changed primary object')
        targets[name] = obj
    report = {'primary_assessment_sha256':native.digest(folder/'comparison/assessment.json'),
              'source_sha256':native.digest(source), 'script_sha256':native.digest(Path(__file__)),
              'sizes':SIZES, 'offsets':'all integers from 0 through n inclusive', 'seed':SEED,
              'patterns':['maximal carry','high bit multiplier with sparse limbs','seeded random operands'], 'checks':{}}
    with tempfile.TemporaryDirectory(dir=dest) as tmp:
        scratch = Path(tmp)
        pair, count = corpus(scratch)
        report.update(records=count, input_sha256=native.digest(pair[0]), oracle_sha256=native.digest(pair[1]),
                      input_bytes=pair[0].stat().st_size, oracle_bytes=pair[1].stat().st_size)
        fixed = scratch/'probe.o'
        gas.run(['gcc',*bench.FLAGS,'-O2','-I',work/'upstream','-c',source,'-o',fixed])
        for name,obj in targets.items():
            exe = scratch/name
            bench.link([fixed,obj],exe,build['spec'])
            gate = audit.checked_execution(exe,pair,scratch)
            report['checks'][name] = {'passed':gate['passed'],'execution':gate,'target_sha256':native.digest(obj),
                                      'probe_binary_sha256':native.digest(exe)}
            if name in primary['controls'] or name == 'int128':
                bench.require(gate['passed'],'compiler failed an API probe')
    native.dump(dest/'checks.json',report)
    print(count,{n:v['passed'] for n,v in report['checks'].items()})


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--run',type=Path,required=True)
    parser.add_argument('--cpu',type=int,default=1)
    args = parser.parse_args()
    with timing._pinned(args.cpu):
        run(args.run.resolve())
