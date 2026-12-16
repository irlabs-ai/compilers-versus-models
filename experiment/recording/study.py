"""Bind every replay to its original answer, GCC controls, inputs, and reader revision."""
from pathlib import Path
import hashlib
import json
import sys

ROOT = Path(__file__).resolve().parent
METHOD = ROOT / 'method'
sys.path.insert(0, str(METHOD))
from archive import digest, require
from publication import extract, records
from suite_worker import WORKLOADS, bench, native

ORIGINAL = '54be8163847fd93c6e932b34b5d51fe42a873277fd4658469d7e1bb0abedc66d'
FROZEN = ('build/manifest.json', 'precision.json', 'submission-freeze.json',
          'behavior/seeds.json', 'behavior/freeze.json', 'control-audit/native-summary.json',
          'control-environment.json', 'corpus-hashes.json')


def method_id():
    names = ('method/source-manifest.json', 'plan.md', 'run.py', 'study.py', 'verify.py')
    hashes = {n: digest(ROOT / n) for n in names}
    return hashlib.sha256(json.dumps(hashes, sort_keys=True).encode()).hexdigest()


def binding(run, rows):
    return {
        'common_inputs': {p: digest(run / p) for p in FROZEN},
        'gcc_binaries': {v: digest(run / 'build' / v)
                         for v in native.load(run / 'build/manifest.json')['median_seconds']},
        'answers': {a: {n: digest(run / a / n) for n in ('request.json', 'response.txt', 'receipt.json')}
                    for a in bench.prompts.SLOTS},
        'materialized': {r['variant']: r['elf_sha256'] for r in rows
                         if r.get('condition') and r.get('elf_sha256')},
    }


def original(packet, run, meta):
    require(meta['id'] == 'publication-03' and meta['mode'] == 'fresh' and
            meta['rules_sha256'] == ORIGINAL, 'wrong source campaign')
    data = records(run, meta['workload'], 'fresh', ORIGINAL)
    require(data == native.load(packet / 'records.json'), 'original records differ from raw evidence')
    return binding(run, data['arms'])


def compare_bindings(before, after):
    for key in ('common_inputs', 'gcc_binaries', 'answers'):
        require(before[key] == after[key], 'replay changed ' + key)
    require(all(after['materialized'].get(a) == sha for a, sha in before['materialized'].items()),
            'an originally built candidate changed')


def check_unit(input_packet, replay_packet):
    with extract(input_packet) as (original_run, meta):
        before = original(input_packet, original_run, meta)
    with extract(replay_packet) as (run, m):
        require(m['mode'] == 'replay' and m['workload'] == meta['workload'] and
                m['rules_sha256'] == ORIGINAL and m['reader_method_sha256'] == method_id()
                and m['original_manifest_sha256'] == digest(input_packet / 'manifest.json'),
                'wrong replay identity')
        data = records(run, meta['workload'], 'fresh', ORIGINAL)
        require(data == native.load(replay_packet / 'records.json'), 'replay records differ from raw evidence')
        compare_bindings(before, binding(run, data['arms']))
    old = native.load(input_packet / 'records.json')
    prior = {a['variant']: a for a in old['arms'] if a.get('condition')}
    result = []
    for a in data['arms']:
        if not a.get('condition'):
            continue
        b = prior.pop(a['variant'])
        result.append(dict(workload=m['workload'], draw=a['variant'], condition=a['condition'],
                           original_status=b['status'], replay_status=a['status'],
                           original_qualified=b['qualified'], replay_qualified=a['qualified'],
                           original_holdout=b.get('holdout_vs_O3'), replay_holdout=a.get('holdout_vs_O3'),
                           replay_screen_lo95=a.get('screen_lo95_vs_O3'),
                           replay_holdout_lo95=a.get('holdout_lo95_vs_O3')))
    require(not prior and len(result) == 12, 'incomplete comparison')
    return result


def write_report(result, check=False, jobs=1):
    import csv
    import io
    from concurrent.futures import ProcessPoolExecutor
    from source_inventory import inventory

    inventory()
    packets = result / 'evidence'
    require({p.name for p in packets.iterdir() if p.is_dir()} == set(WORKLOADS), 'expect all nine replay packets')
    with ProcessPoolExecutor(max_workers=jobs) as pool:
        units = list(pool.map(check_unit, [ROOT / 'inputs' / w for w in WORKLOADS], [packets / w for w in WORKLOADS]))
    rows = [row for group in units for row in group]
    require(len(rows) == 108, 'expect 108 original draws')
    stream = io.StringIO(newline='')
    writer = csv.DictWriter(stream, fieldnames=rows[0].keys())
    writer.writeheader()
    writer.writerows(rows)
    counts = []
    for kind in ('bare', 'production'):
        g = [r for r in rows if r['condition'] == kind]
        counts.append((kind, len(g), sum(r['original_qualified'] for r in g),
                       sum(r['original_status'] == 'no binary' and r['replay_status'] != 'no binary' for r in g),
                       sum(r['original_status'] == 'no binary' and r['replay_qualified'] for r in g),
                       sum(r['replay_qualified'] for r in g)))
    lines = ['# Replaying the original optimization answers', '',
             'We scored the same 108 model answers twice. Each routine retained its original GCC binaries, driver, test inputs, and timing design. The replay rebuilt each answer through the revised reader, rechecked behavior, and retimed the entire cohort.', '',
             '| Prompt | Answers | Originally qualified | Newly built | Newly built and qualified | Qualified in replay |',
             '| --- | ---: | ---: | ---: | ---: | ---: |',
             *['| ' + ' | '.join(map(str, line)) + ' |' for line in counts], '',
             'A qualified answer passes the behavioral checks and has a lower 95% throughput bound above 1.02× GCC in both timing phases. A previously built answer may change timing verdict when remeasured. The draw table shows every transition.', '',
             '[All 108 paired outcomes](draws.csv) · [Replay design](../../plan.md)', '']
    files = {'draws.csv': stream.getvalue().encode(), 'RESULTS.md': '\n'.join(lines).encode()}
    for name, content in files.items():
        path = result / name
        if check or path.exists():
            require(path.read_bytes() == content, 'derived table differs ' + name)
        else:
            path.write_bytes(content)
    print('Verified 108 paired first answers', flush=True)
