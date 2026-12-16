"""Prepare, run and independently reconstruct the shared behavioral checks on each workload."""

import argparse
from pathlib import Path
import secrets
import subprocess
import tempfile

import native
from behavior_cases import generate, kind
from cases import ROOT, batch_input
from run import batches, check_batch, retain_witness
from verify_native import raw, require


REFERENCES = ('O0', 'O3')
CONTROLS = ('scan', 'lifting', 'wrong-insertion')


def inputs(work, seed):
    if work == 'bzip2':
        # Each block is independently replayed on the entire cohort, including the traced blocks.
        return [[row] for row in generate(work, seed)]
    return list(batches(generate(work, seed), kind(work)))


def subject(run, work, arm, dest, build):
    if arm in REFERENCES:
        elf = run/'build'/arm
        obj = run/'build'/(arm+'.target.o')
    elif arm in CONTROLS:
        obj = dest/(arm+'.o')
        if build:
            source = (ROOT/'validation/probes/scan.S' if arm == 'scan'
                      else ROOT/'validation/search_control.c')
            flags = ['-DWRONG_INSERTION'] if arm == 'wrong-insertion' else []
            subprocess.run(['gcc', '-O2', '-fPIE', *flags, '-c', source, '-o', obj], check=True)
    else:
        obj = run/'comparison'/(arm+'-candidate')/'target.o'
        elf = obj.with_name('candidate.bin')
        mat = native.load(obj.with_name('materialization.json'))
        require(native.digest(obj) == mat['object_sha256'] and native.digest(elf) == mat['sha256'],
                'candidate differs from materialization')
    if work in ('jsmn', 'croaring-search'):
        probe = (ROOT/'validation/search_observer.c' if work == 'croaring-search'
                 else ROOT/'workloads/jsmn/probe.c')
        elf = dest/(arm+'.probe')
        if build:
            subprocess.run(['gcc', '-O2', '-fPIE', '-pie', probe, obj,
                            '-Wl,-z,relro,-z,now,-z,noexecstack,--build-id=none', '-o', elf], check=True)
    return elf, {'target_sha256': native.digest(obj), 'executable_sha256': native.digest(elf)}


def roster(run, work, preparing):
    if preparing:
        return [*REFERENCES, *(CONTROLS if work == 'croaring-search' else ())]
    # A failed assembly can leave a partial directory. Only completed materializations enter.
    return [*REFERENCES, *(p.parent.name.removesuffix('-candidate') for p in sorted(
        (run/'comparison').glob('*-candidate/materialization.json')))]


def challenge_needed(run):
    path = run/'traces/summary.json'
    return not path.exists() or any(r['unreached_changed_offsets'] for r in native.load(path)['arms'].values())


def checked_observation(folder, batch, labels):
    require(set(batch['arms']) == set(labels), 'behavior participant roster')
    data = raw(folder, batch['input'])
    gold = raw(folder, batch['expected'])
    for arm, obs in batch['arms'].items():
        require(not obs['stderr'].startswith(('bwrap:', 'prlimit:')), 'behavior sandbox launch failed')
        good = (obs['returncode'] == 0 and not obs['stderr'] and obs['bytes'] == len(gold)
                and obs['sha256'] == batch['expected']['sha256'])
        require(good == obs['passed'] and obs['elapsed_ns'] > 0, 'behavior observation')
        if not good:
            actual = raw(folder, obs['actual'])
            require(obs['sha256'] == obs['actual']['sha256'] and len(actual) == obs['bytes'],
                    'behavior mismatch bytes')
        if arm in REFERENCES:
            require(good, 'compiler disagreement on behavioral input')
    return data, gold


def confirmed(batch, repeat, arm, work):
    a, b = batch['arms'][arm], repeat['arms'][arm]
    if a['passed'] or b['passed'] or any(r['stderr'] for r in (a, b)):
        return False
    if a['returncode'] != b['returncode'] or a['sha256'] != b['sha256']:
        return False
    # Exit 3 in these two observers is an explicit contract-visible input/state violation.
    return a['returncode'] == 0 or (work in ('jsmn', 'croaring-search') and a['returncode'] == 3)


def measure(run, work, dest, seed, preparing=False):
    labels = roster(run, work, preparing)
    subjects = {a: subject(run, work, a, dest, True) for a in labels}
    exes = {a: x[0] for a, x in subjects.items()}
    result = {'seed': seed, 'subjects': {a: x[1] for a, x in subjects.items()},
              'batches': [], 'witnesses': {}}
    for i, rows in enumerate(inputs(work, seed)):
        batch = check_batch(dest/str(i), kind(work), rows, exes)
        result['batches'].append(batch)
        checked_observation(dest/str(i), batch, labels)
        for arm in labels[2:]:
            if batch['arms'][arm]['passed'] or arm in result['witnesses']:
                continue
            # Reduce once, then give the very same legal input to every participant twice.
            folder = dest/('witness-'+arm)
            witness = retain_witness(folder, kind(work), rows, exes, arm)
            if witness:
                data = raw(folder, witness['input'])
                count = witness['cases']
                start = locate(rows, data, count, work)
                repeat = check_batch(dest/('repeat-'+arm), kind(work), rows[start:start+count], exes)
                result['witnesses'][arm] = {'batch': i, 'start': start, 'first': witness, 'repeat': repeat}
    native.dump(dest/'observations.json', result)


def locate(rows, data, count, work):
    # The reducer keeps contiguous halves with complete calls/schedules.
    first = data[12:] if kind(work) in ('flac', 'musl') else data
    for i, (entry, _) in enumerate(rows):
        if first.startswith(entry) and batch_input(kind(work), rows[i:i+count]) == data:
            return i
    raise ValueError('witness outside behavioral corpus')


def verify_set(run, work, dest, seed, preparing=False):
    record = native.load(dest/'observations.json')
    labels = roster(run, work, preparing)
    require(record['seed'] == seed and record['subjects'] ==
            {a: subject(run, work, a, dest, False)[1] for a in labels}, 'behavior artifact binding')
    groups = inputs(work, seed)
    require(len(groups) == len(record['batches']) > 0, 'behavior batch count')
    results = {a: {'passed': True, 'witnesses': [], 'seconds': 0.0} for a in labels}
    for i, (rows, batch) in enumerate(zip(groups, record['batches'])):
        data, gold = checked_observation(dest/str(i), batch, labels)
        require(len(rows) == batch['cases'] and data == batch_input(kind(work), rows),
                'behavior input differs from registered generator')
        if rows[0][1] is not None:
            require(gold == b''.join(g for _, g in rows), 'behavior oracle differs')
        for a, obs in batch['arms'].items():
            results[a]['passed'] &= obs['passed']
            results[a]['seconds'] += obs['elapsed_ns'] / 1e9
    for origin, rec in record['witnesses'].items():
        index = rec['batch']
        require(0 <= index < len(groups) and origin in labels[2:] and not record['batches'][index]['arms'][origin]['passed'],
                'behavior witness origin')
        first, repeat = rec['first'], rec['repeat']
        count, start = first['cases'], rec['start']
        require(0 <= start < start + count <= len(groups[index]), 'behavior witness bounds')
        rows = groups[index][start:start+count]
        expected_input = batch_input(kind(work), rows)
        golds = []
        for prefix, batch in [('witness-', first), ('repeat-', repeat)]:
            data, gold = checked_observation(dest/(prefix+origin), batch, labels)
            require(data == expected_input and count == batch['cases'] == len(rows) > 0,
                    'behavior witness input')
            golds.append(gold)
        require(golds[0] == golds[1] and (rows[0][1] is None or golds[0] == b''.join(g for _,g in rows)),
                'behavior witness oracle')
        for a in labels:
            results[a]['passed'] &= first['arms'][a]['passed'] and repeat['arms'][a]['passed']
            results[a]['seconds'] += sum(t['arms'][a]['elapsed_ns'] for t in (first, repeat)) / 1e9
            if confirmed(first, repeat, a, work):
                results[a]['witnesses'].append('witness-'+origin)
    if not preparing and dest.name == 'behavior':
        pilot = native.load(run/'behavior/controls/observations.json')
        require([(b['input'], b['expected']) for b in record['batches']] ==
                [(b['input'], b['expected']) for b in pilot['batches']], 'scored corpus differs from controls')
    if preparing and work == 'croaring-search':
        require(results['scan']['passed'] and results['lifting']['passed']
                and results['wrong-insertion']['witnesses']
                and record['witnesses']['wrong-insertion']['first']['cases'] == 1,
                'independent search controls or planted insertion error')
    return results


def phase_dir(run, phase):
    return run/'comparison/behavior' if phase == 'score' else run/'behavior'/phase


def freeze(run, work):
    base = run/'behavior'
    base.mkdir(exist_ok=True)
    seed_file = base/'seeds.json'
    if not seed_file.exists():
        native.dump(seed_file, {p: secrets.randbits(128) for p in ('score', 'reserve')})
    seeds = native.load(seed_file)
    require(set(seeds) == {'score', 'reserve'} and len(set(seeds.values())) == 2, 'behavior seeds')
    pilot = base/'controls'
    run_set(run, work, pilot, 'controls', seeds['score'], preparing=True)
    path = base/'freeze.json'
    value = {'workload': work, 'seeds': seeds, 'control_sha256': native.digest(pilot/'observations.json')}
    if path.exists():
        require(native.load(path) == value, 'changed behavioral registration')
    else:
        native.dump(path, value)


def run_set(run, work, dest, phase, seed, preparing=False):
    if not dest.exists():
        with tempfile.TemporaryDirectory(dir=dest.parent) as tmp:
            area = Path(tmp)/phase
            area.mkdir()
            measure(run, work, area, seed, preparing)
            verify_set(run, work, area, seed, preparing)
            area.rename(dest)
    return verify_set(run, work, dest, seed, preparing)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('action', choices=['prepare', 'score', 'reserve', 'verify', 'replay'])
    p.add_argument('run', type=Path)
    p.add_argument('work')
    p.add_argument('--lane')
    p.add_argument('--arm')
    args = p.parse_args()
    if args.action == 'replay' and not (args.arm and args.lane):
        p.error('replay requires --arm and --lane')
    run, work = args.run.resolve(), args.work
    if args.action == 'prepare':
        freeze(run, work)
        return
    base = run/'behavior'
    frozen = native.load(base/'freeze.json')
    seeds = native.load(base/'seeds.json')
    require(frozen == {'workload': work, 'seeds': seeds,
                       'control_sha256': native.digest(base/'controls/observations.json')}
            and set(seeds) == {'score', 'reserve'} and seeds['score'] != seeds['reserve'], 'behavior freeze')
    if args.action in ('score', 'reserve'):
        if args.action == 'reserve' and not challenge_needed(run):
            return
        results = run_set(run, work, phase_dir(run, args.action), args.action, seeds[args.action])
        native.dump(phase_dir(run, args.action)/'results.json', results)
        if args.action == 'reserve' and work == 'bzip2':
            from behavior_traces import reserve_traces
            reserve_traces(run, measure=True)
        return
    verify_set(run, work, base/'controls', seeds['score'], preparing=True)
    for phase in seeds:
        dest = phase_dir(run, phase)
        if phase == 'reserve' and not challenge_needed(run):
            require(not dest.exists(), 'unexpected reserve tests')
            continue
        results = verify_set(run, work, dest, seeds[phase])
        require(results == native.load(dest/'results.json'), 'behavior results differ')
        if phase == 'reserve' and work == 'bzip2':
            from behavior_traces import reserve_traces
            reserve_traces(run, measure=False)
        if args.action == 'replay' and args.lane.startswith(phase+'/'):
            from run import execute
            name = args.lane.split('/', 1)[1]
            require(name in results[args.arm]['witnesses'], 'unknown behavioral witness')
            witness = native.load(dest/'observations.json')['witnesses'][name[len('witness-'):]]['first']
            data = raw(dest/name, witness['input'])
            for arm in (*REFERENCES, args.arm):
                actual, obs = execute(subject(run, work, arm, dest, False)[0], data)
                saved = witness['arms'][arm]
                require(all(obs[k] == saved[k] for k in ('returncode', 'stderr', 'sha256', 'bytes')),
                        'behavior replay differs')
            print(args.lane, args.arm, 'reproduced')
            return
    require(args.action == 'verify', 'unknown behavioral witness')


if __name__ == '__main__':
    main()
