"""Time GCC's explicit full-width expression alongside the primary passing binaries."""
import argparse
import json
import os
from pathlib import Path
import statistics
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT.parents[1]/'harness'))
import native
import timing
import assess
import bench
import assembly as gas


def compile_control(source, out, fixed, spec):
    samples = []
    for number in range(5):
        with tempfile.TemporaryDirectory(dir=out) as temp:
            scratch = Path(temp)
            obj, candidate = scratch/'target.o', scratch/'candidate.bin'
            start = time.monotonic()
            bench.compile_one(source, obj, 'O3', spec)
            compiled = time.monotonic()
            bench.link([*fixed, obj], candidate, spec)
            finished = time.monotonic()
            for file in (obj, candidate, scratch/'candidate.bin.full'):
                if number == 0:
                    file.replace(out/file.name)
                else:
                    bench.require(native.digest(file) == native.digest(out/file.name), 'nonreproducible control build')
            samples.append({'target_compile_seconds':compiled-start, 'link_strip_seconds':finished-compiled,
                            'seconds':finished-start})
    return samples


def run(run_dir, cpu):
    bench.require(os.geteuid() != 0, 'use an unprivileged native account')
    work = ROOT
    spec = native.load(work/'spec.json')
    frozen = assess.verify_build(work,run_dir)
    inputs = assess.corpora(work,run_dir,spec)
    primary_path = run_dir/'comparison/assessment.json'
    primary = native.load(primary_path)
    bench.require(primary['status']=='completed' and primary['host']==native.host(cpu),
                  'requires completed primary assessment on the same host')
    out, build = run_dir/'int128-control', run_dir/'build'
    gas.fresh(out)
    source = out/'int128.c'
    source.write_bytes(Path(__file__).with_name('int128.c').read_bytes())
    fixed = [build/name for name in frozen['fixed']]
    samples = compile_control(source, out, fixed, spec)
    controls = {'O3':build/'O3', 'int128':out/'candidate.bin'}
    for name in bench.prompts.slots(run_dir):
        if primary['checks'][name]['status'] == 'passed':
            exe = run_dir/'comparison'/(name+'-candidate')/'candidate.bin'
            bench.require(native.digest(exe) == primary['materialization'][name]['sha256'], 'changed primary candidate')
            controls[name] = exe
    check_dir = out/'checks'
    check_dir.mkdir()
    gates = {}
    for label, binary in controls.items():
        gates[label] = assess.check(binary, label, build/'O0.full', spec, inputs, check_dir)
        if gates[label]['status']!='passed' or not gates[label]['gates']['coverage']['changed_reached']:
            raise ValueError('frozen gate failed for '+label)
    flags = [*bench.FLAGS, *spec.get('cflags',[]), '-O3']
    ldflags = [*gas.LDFLAGS, *spec.get('ldflags',[])]
    report = {'scope':'explanatory GCC C source control after primary comparison', 'status':'started',
              'cpu':cpu, 'host':primary['host'], 'primary_assessment_sha256':native.digest(primary_path),
              'build_manifest_sha256':native.digest(build/'manifest.json'),
              'corpus_sha256':native.digest(run_dir/'corpus-hashes.json'), 'flags':flags, 'ldflags':ldflags,
              'commands':[['gcc',*flags,'-c','int128.c','-o','target.o'],
                          ['gcc',*gas.LDFLAGS,*frozen['fixed'],'target.o',*spec.get('ldflags',[]),'-o','candidate.bin.full'],
                          ['strip','--strip-all','-o','candidate.bin','candidate.bin.full']],
              'fixed_objects':{p.name:native.digest(p) for p in fixed}, 'source_sha256':native.digest(source),
              'script_sha256':native.digest(Path(__file__)), 'object_sha256':native.digest(out/'target.o'),
              'binary_sha256':{n:native.digest(p) for n,p in controls.items()},
              'clean_target_link_strip_samples':samples,
              'median_target_link_strip_seconds':statistics.median(v['seconds'] for v in samples),
              'checks':gates, 'phases':{}}
    gas.dump(out/'assessment.json',report)
    for phase,seed in bench.SEEDS.items():
        folder = out/phase
        result = timing.run_timing({n:native.launch(v) for n,v in controls.items()},
                                   {m:inputs[phase+'-'+m] for m in spec['mixes']},folder,
                                   blocks=bench.BLOCKS,seed=seed,reference_labels=tuple(controls),cpu=cpu)
        bench.require(not result['failures'], 'control timing failure')
        assess.per_mix(result,folder/'samples.jsonl')
        gas.dump(folder/'timing.json',result)
        report['phases'][phase] = {'timing_sha256':native.digest(folder/'timing.json'),
                                   'samples_sha256':native.digest(folder/'samples.jsonl'),
                                   'int128_speedup':result['speedups']['int128']}
        gas.dump(out/'assessment.json',report)
    report['status'] = 'completed'
    gas.dump(out/'assessment.json',report)
    print(json.dumps(report['phases']['holdout']['int128_speedup']))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--run',type=Path,required=True)
    parser.add_argument('--cpu',type=int,default=1)
    args = parser.parse_args()
    with timing._pinned(args.cpu):
        run(args.run.resolve(),args.cpu)
