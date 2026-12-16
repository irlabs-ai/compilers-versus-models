"""Verify this experiment’s frozen sources, compiled programs, audits and paired timings."""
import hashlib
import json
import math
import random
import statistics

import bench
import request
import timing




def read(path):
    return json.loads(path.read_text())


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def check(condition, message):
    if not condition:
        raise ValueError(message)


def check_order(rows, variants, mixes, blocks, seed):
    rng = random.Random(seed)
    failed = set()
    index = 0
    for block in range(-1, blocks):
        names = list(mixes)
        rng.shuffle(names)
        for mix in names:
            order = list(variants)
            rng.shuffle(order)
            for position, label in enumerate(order):
                if label in failed:
                    continue
                check(index < len(rows), 'incomplete randomized timing block')
                row = rows[index]
                index += 1
                check((row['block'], row['input'], row['position'], row['variant']) ==
                      (block, mix, position, label), 'sampling order differs from the seeded schedule')
                if row['status'] != 'pass':
                    failed.add(label)
    check(index == len(rows), 'extra timing samples')


def phase(run, name, info, corpus, intervals, comparison='comparison'):
    folder = run/comparison/name
    summary = read(folder/'timing.json')
    mixes = info['mixes']
    check(summary['blocks'] == info['blocks'] and info['blocks'] in (24, 48, 96, 192, 384) and summary['bootstrap_draws'] == 2000 and
          summary['seed'] == info['seeds'][name] == bench.SEEDS[name], 'phase settings differ')
    for mix in mixes:
        check(summary['inputs'][mix] == corpus['streams'][name+'-'+mix], f'{name}/{mix} corpus mismatch')
    rows = [json.loads(line) for line in (folder/'samples.jsonl').read_text().splitlines()]
    if comparison == 'rehearsal':
        check(set(summary['commands']) == {'A', 'B'} and summary['commands']['A'] == summary['commands']['B'],
              'A/A commands must run the same binary')
        labels = ('A', 'B')
    elif comparison == 'int128-control':
        labels = ('O3', 'int128', *bench.prompts.slots(run))
    else:
        labels = (*info['controls'], *bench.prompts.slots(run))
    roster = [label for label in labels if label in summary['commands']]
    check(set(roster) == set(summary['commands']), 'unexpected timing label')
    check_order(rows, roster, mixes, summary['blocks'], summary['seed'])
    cells, seen, failed = {}, set(), set()
    for row in rows:
        key = (row['variant'],row['input'],row['block'])
        valid_block = (row['phase'] == 'warmup' and row['block'] == -1 or
                       row['phase'] == 'timed' and 0 <= row['block'] < summary['blocks'])
        check(key not in seen and valid_block and row['elapsed_ns'] > 0 and row['input'] in mixes and
              row['variant'] in summary['commands'], 'bogus or duplicate timing observation')
        seen.add(key)
        if row['status'] != 'pass':
            failed.add(row['variant'])
            continue
        check(row['returncode'] == 0 and row['stderr_bytes'] == 0, 'invalid process result')
        expected = summary['inputs'][row['input']]
        check(row['stdout_sha256'] == expected['output_sha256'] and row['stdout_bytes'] == expected['output_bytes'], 'timed oracle mismatch')
        if row['phase'] == 'timed':
            cells[key] = row['elapsed_ns']
    check(failed == set(summary['failures']) and set(summary['speedups']) == set(summary['commands']) - failed, 'timing arm outcomes disagree')
    scores = {}
    for label, refs in summary['speedups'].items():
        check(label not in summary['failures'] and set(refs) == set(summary['median_ms']), 'timing roster mismatch')
        check(all((label,m,-1) in seen for m in mixes), 'missing warmup')
        times = {model:{m:[cells[model,m,i] for i in range(summary['blocks'])] for m in mixes} for model in refs}
        for m in mixes:
            check(statistics.median(times[label][m])/1e6 == summary['median_ms'][label][m], 'median mismatch')
        for ref, value in refs.items():
            by_input = {m:statistics.median([b/a for a,b in zip(times[label][m],times[ref][m])]) for m in mixes}
            check(by_input == value['by_input'] and math.isclose(statistics.geometric_mean(by_input.values()),value['ratio'],rel_tol=1e-12), 'raw paired ratios disagree')
            if intervals and ref in ('O0', 'O1', 'O2', 'O3', 'O3.scoped', 'A', 'B'):
                calc = timing._speedup({k:{m:v[m] for m in mixes} for k,v in times.items()},label,ref,summary['seed']+1,summary['bootstrap_draws'])
                check(all(math.isclose(a,b,rel_tol=1e-12) for a,b in zip(calc['ci95'],value['ci95'])), 'bootstrap interval disagrees')
                for mix in mixes:
                    subset = {key:{mix:times[key][mix]} for key in (label,ref)}
                    point = timing._speedup(subset,label,ref,summary['seed']+1,summary['bootstrap_draws'])
                    check(all(math.isclose(a,b,rel_tol=1e-12) for a,b in zip(point['ci95'],value['by_input_ci95'][mix])), 'per-family interval disagrees')
        scores[label] = refs
    for label, outcome in ({} if comparison == 'rehearsal' else info['checks']).items():
        status = outcome['status']
        if status == 'passed':
            check(label in scores, f'{label} passed but its score is missing')
    return {'scores':scores,'median_ms':summary['median_ms'],'samples':len(rows)}


def verify_packet(run):
    # Only archival manifests present in this packet are checked. Fresh runs use their own embedded identity records.
    manifests = [read(p) for p in sorted(run.glob('*checksums.json'))]
    sums = run/'EVIDENCE-SHA256SUMS'
    if sums.is_file():
        manifests.append({name:digest for digest,name in (row.split(maxsplit=1) for row in sums.read_text().splitlines())})
    for manifest in manifests:
        for filename, digest in manifest.items():
            check(sha(run/filename)==digest, f'archived artifact changed: {filename}')


def verify_mutation(work, run):
    result = read(run/'mutation-checks.json')
    for stage in ('ordinary', 'audit'):
        if work.name in ('musl-scalbn', 'flac-restore'):
            observed = result['results'][stage]
            expected = work.name == 'flac-restore' and stage == 'ordinary'
            found = observed['original']['passed'] and observed['mutant']['passed'] == expected
        elif work.name in ('croaring-search', 'webp-green'):
            found = result['suites'][stage]['passed'] == (stage == 'ordinary')
        else:
            cases = result['cases']
            found = (len(cases) >= 2 and cases['baseline'][stage]['matches'] and
                     all(not steps[stage]['matches'] for name, steps in cases.items() if name != 'baseline'))
        check(found, f'{work.name}/{stage} planted defect result differs')


def verify_wide_multiply(work, run, info, corpus, intervals):
    folder = run/'int128-control'
    details = read(folder/'assessment.json')
    check(details['status']=='completed' and details['primary_assessment_sha256']==sha(run/'comparison/assessment.json'), 'four-way source assessment mismatch')
    check(details['source_sha256']==sha(work/'controls/int128.c') and details['object_sha256']==sha(folder/'target.o'), 'four-way source or object mismatch')
    check(details['binary_sha256']['int128']==sha(folder/'candidate.bin'), 'wide multiply ELF changed')
    for label in bench.prompts.slots(run):
        if label in details['binary_sha256']:
            check(details['binary_sha256'][label]==info['materialization'][label]['sha256'], 'four-way model ELF changed')
    for stage,record in details['phases'].items():
        check(record['samples_sha256']==sha(folder/stage/'samples.jsonl') and record['timing_sha256']==sha(folder/stage/'timing.json'), 'four-way measurements changed')
        scored = phase(run, stage, {**info,'checks':details['checks']}, corpus, intervals, 'int128-control')
        check(scored['scores']['int128']==record['int128_speedup'], 'wide multiply ratio disagrees')
    overlap = read(run/'overlap-api/checks.json')
    check(overlap['checks']['int128']['passed'] and overlap['checks']['int128']['target_sha256']==details['object_sha256'], 'wide multiply overlap check failed')


def validate(work, run, intervals=False):
    verify_packet(run)
    verify_mutation(work, run)
    info = read(run/'comparison/assessment.json')
    build = read(run/'build/manifest.json')
    corp = read(run/'corpus-hashes.json')
    check(info['status'] == 'completed' and info['mode'] == 'assess' and info['workload'] == work.name == build['workload'], 'incomplete or incompatible run')
    check(info['corpus_sha256'] == sha(run/'corpus-hashes.json') and info['manifest_sha256'] == sha(run/'build/manifest.json'), 'assessment provenance mismatch')
    spec = read(work/'spec.json')
    expected = set(bench.LEVELS) | ({'O3.scoped'} if spec.get('isa') == 'scalar' else set())
    check(build['spec'] == spec and info['mixes'] == spec['mixes'] and info['symbol'] == spec['symbol'] and
          set(info['controls']) == expected == set(build['median_seconds']) and set(info['checks']) == expected | set(bench.prompts.slots(run)),
          'registered workload or comparison roster differs')
    check(build['sha256'] and build['sources'] == bench.source_hashes(work), 'source inventory changed')
    for label in expected:
        measurements = build['seconds'][label]
        check(len(measurements) == 5 and all(t > 0 for t in measurements) and
              statistics.median(measurements) == build['median_seconds'][label], 'clean compiler build medians disagree')
    check(info['host'] == read(run/'comparison/host.json'), 'comparison host differs')
    for n, digest in build['sha256'].items():
        check(sha(run/'build'/n) == digest, f'{work.name}/build/{n} changed')
    for n, digest in build['sources'].items():
        check(sha(work/n) == digest, f'{work.name}/source/{n} changed')
    slots = {}
    for label in bench.prompts.slots(run):
        slot = run/label
        receipt, plan, body = [read(slot/n) for n in ('receipt.json','plan.json','request.json')]
        check(receipt['request_sha256'] == plan['request_sha256'] == sha(slot/'request.json'), 'request receipt hash mismatch')
        system, listing, entry, visible_work = bench.prompts.interface(run, spec, label)
        check(body['instructions'] == system.read_text() and body['input'] == listing.read_text(), 'visible prompt mismatch')
        check(plan['system_sha256'] == sha(system) and plan['input_sha256'] == sha(listing) and
              plan['functions'] == [entry] and plan['answer_format'] == 'functions' and
              receipt['metadata'] == body['metadata'] and body['metadata']['workload'] == visible_work and
              body['reasoning'] == request.MATCHED_REASONING and body['max_output_tokens'] == 128000,
              'registered prompt, reasoning configuration, or workload identity differs')
        check(receipt['model_requested'] == body['model'] == request.MODEL_IDS[label] and receipt['max_output_tokens'] == 128000, 'wrong model setup')
        attempt = read(slot/'attempt.json')
        check(attempt['request_sha256']==receipt['request_sha256'] and attempt['client_request_id']==receipt['client_request_id']==body['metadata']['run']==plan['client_request_id'], 'attempt identity mismatch')
        request.verify_response_settings(receipt, label)
        if receipt.get('response_id'):
            check(receipt['response_id']==read(slot/'response-id.json')['response_id'], 'response ID mismatch')
        if receipt['status']=='solution':
            check(json.loads((slot/'response.txt').read_text())==read(slot/'solution.json'), 'saved answer disagrees with the recorded response')
        gates = info['checks'][label].get('gates',{})
        if label in info['materialization']:
            dest = run/'comparison'/(label+'-candidate')
            mat = info['materialization'][label]
            check(mat == read(dest/'materialization.json') and mat['object_sha256'] == sha(dest/'target.o') and
                  mat['sha256'] == sha(dest/'candidate.bin') and mat['fixed_objects'] == {n:build['sha256'][n] for n in build['fixed']},
                  'assembled candidate or linked fixed objects changed')
        if info['checks'][label]['status'] == 'passed':
            candidate = run/'comparison'/(label+'-candidate')
            behavioral = (run/'behavior/freeze.json').is_file()
            check(receipt['status'] == 'solution' and all(gates[k]['passed'] for k in ('ordinary','audit','memory','witness','memcheck')) and
                  (behavioral or (gates['callgrind']['passed'] and gates['coverage']['changed_reached'] > 0)), 'incomplete correctness evidence')
            mat = info['materialization'][label]
            assembly = read(slot/'solution.json')['functions'][entry]
            check(mat['sha256'] == sha(candidate/'candidate.bin') and mat['assembly_sha256'] == receipt['assembly_sha256'][entry] == hashlib.sha256(assembly.encode()).hexdigest(), 'materialization changed')
        slots[label] = receipt
    abi = read(run/'abi/checks.json')
    check(abi['negative_control']['returncode'] == 86 and abi['workload'] == work.name, 'incomplete ABI controls')
    for label in info['controls']:
        check(abi['checks'][label]['passed'], 'compiler ABI control failed')
    rehearsal = read(run/'rehearsal/assessment.json')
    check(rehearsal['status'] == 'completed' and rehearsal['negative_control']['status'] == info['negative_control']['status'] == 'wrong_output', 'missing rehearsal or negative control')
    check(rehearsal['mode'] == 'rehearse' and rehearsal['host'] == info['host'] == read(run/'rehearsal/host.json') and
          all(rehearsal[k] == info[k] for k in ('symbol','workload','controls','mixes','corpus_sha256','manifest_sha256','blocks','seeds')) and
          all(rehearsal['checks'][label]['status'] == 'passed' for label in expected), 'compiler rehearsal differs from comparison')
    for stage in bench.SEEDS:
        phase(run, stage, rehearsal, corp, False, 'rehearsal')
    phases = {p:phase(run,p,info,corp,intervals) for p in ('screen','holdout')}
    for label in bench.prompts.slots(run):
        if info['checks'][label]['status'] == 'passed':
            for ref in ('O0','O3'):
                qualified = all(p['scores'][label][ref]['ci95'][0] > 1.02 for p in phases.values())
                check(info['checks'][label]['qualified_vs_'+ref] == qualified, 'performance qualification disagrees')
            row = abi['checks'][label]
            check(row['target_sha256'] == info['materialization'][label]['object_sha256'], 'ABI object changed')
            if not row['passed']:
                info['checks'][label].update(status='abi_failed',qualified_vs_O0=False,qualified_vs_O3=False)
    supplemental = {
        'mini-gmp-addmul': ('overlap-api/checks.json', 'checks', 'target_sha256', 'object_sha256'),
        'csparse-dfs': ('invalid-api/checks.json', 'checks', 'target_sha256', 'object_sha256'),
        'croaring-search': ('high-insertions.json', 'variants', 'elf_sha256', 'sha256'),
    }
    if work.name in supplemental:
        path, key, artifact, primary = supplemental[work.name]
        cases = read(run/path)[key]
        check(all(cases[k]['passed'] for k in info['controls']), 'supplementary compiler control failed')
        for label in info['materialization']:
            check(cases[label][artifact] == info['materialization'][label][primary], 'supplementary artifact hash differs')
            if info['checks'][label]['status'] == 'passed' and not cases[label]['passed']:
                info['checks'][label].update(status='supplementary_audit_failed',qualified_vs_O0=False,qualified_vs_O3=False)
    for p in phases.values():
        for label in bench.prompts.slots(run):
            if info['checks'][label]['status'] != 'passed':
                p['scores'].pop(label,None)
                for refs in p['scores'].values():
                    refs.pop(label,None)
    return {'id':work.name,'info':info,'build':build,'model':slots,'phase':phases}
