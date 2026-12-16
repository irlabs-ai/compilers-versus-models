"""Rebuild and rescore the archived one-shot answers on isolated lab CPUs."""
import argparse
import fcntl
import os
from pathlib import Path
import re
import shutil
import sys
import tempfile
from study import ROOT, ORIGINAL, WORKLOADS, binding, compare_bindings, digest, extract, method_id, native, original, records, require
from lab_prepare import machine
from publication import pack
from source_inventory import inventory
from suite_worker import bench
from run import score_candidates, stamp

COMMON = ('build', 'corpus', 'corpus-hashes.json', 'compiler-only', 'control-audit',
          'control-environment.json', 'commands.jsonl', 'rehearsal', 'precision.json', 'design.json',
          'submission-freeze.json', 'attempts', 'prompt-rehearsal.json', 'topology.json',
          'mutation-checks.json', 'induction-controls', *bench.prompts.SLOTS)


def prepare(packet, work, run, cpu):
    with extract(packet) as (source, m):
        before = original(packet, source, m)
        require(m['cpu'] == cpu and native.load(source / 'control-environment.json') ==
                dict(host=native.host(cpu), topology=machine(cpu),
                     controls_source_sha256=native.load(source / 'control-environment.json')['controls_source_sha256']),
                'original control host or isolated CPU differs')
        if not run.exists():
            with tempfile.TemporaryDirectory(dir=run.parent) as tmp:
                dest = Path(tmp) / work
                dest.mkdir()
                for name in (*COMMON, *(p.name for p in source.glob('rehearsal-*')),
                             'behavior/controls', 'behavior/seeds.json', 'behavior/freeze.json'):
                    src = source / name
                    if not src.exists():
                        require(name == 'induction-controls' and work != 'croaring-search', 'missing input ' + name)
                        continue
                    target = dest / name
                    target.parent.mkdir(parents=True, exist_ok=True)
                    if src.is_dir():
                        shutil.copytree(src, target)
                    else:
                        shutil.copy2(src, target)
                native.dump(dest / 'replay-input.json', {'input_sha256': digest(packet / 'manifest.json'),
                                                        'reader_method_sha256': method_id()})
                dest.rename(run)
    require(native.load(run / 'replay-input.json') == {'input_sha256': digest(packet / 'manifest.json'),
            'reader_method_sha256': method_id()}, 'changed method or read-only input')
    return before


def measure(args, work):
    packet = ROOT / 'inputs' / work
    base = ROOT / 'local-runs' / args.id
    base.mkdir(parents=True, exist_ok=True)
    run = base / work
    result = ROOT / 'results' / args.id / 'evidence' / work
    result.parent.mkdir(parents=True, exist_ok=True)
    with (base / (work + '.lock')).open('a') as lock, (Path(tempfile.gettempdir()) /
          f'big-experiment-{os.getuid()}-cpu{args.cpu}.lock').open('a') as core:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        fcntl.flock(core, fcntl.LOCK_EX)
        if result.exists():
            from study import check_unit
            check_unit(packet, result)
            return
        before = prepare(packet, work, run, args.cpu)
        stamp(run / 'started-utc.txt')
        score_candidates(run, work, args.cpu, args.proof_python)
        data = records(run, work, 'fresh', ORIGINAL)
        compare_bindings(before, binding(run, data['arms']))
        with tempfile.TemporaryDirectory(dir=result.parent) as tmp:
            out = Path(tmp) / work
            out.mkdir()
            native.dump(out / 'records.json', data)
            native.dump(out / 'manifest.json', dict(id=args.id, mode='replay', workload=work, cpu=args.cpu,
                        rules_sha256=ORIGINAL, reader_method_sha256=method_id(),
                        original_manifest_sha256=digest(packet / 'manifest.json'),
                        records_sha256=digest(out / 'records.json'), parts=pack(run, out)))
            out.rename(result)
    print(work, 'recorded', flush=True)


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--id', required=True)
    p.add_argument('--workload', choices=WORKLOADS)
    p.add_argument('--cpu', default=1, type=int)
    p.add_argument('--proof-python', default=sys.executable)
    a = p.parse_args()
    require(re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}', a.id), 'invalid run ID')
    machine(a.cpu)
    inventory()
    for work in ([a.workload] if a.workload else WORKLOADS):
        measure(a, work)
    if not a.workload:
        from study import write_report
        write_report(ROOT / 'results' / a.id)
