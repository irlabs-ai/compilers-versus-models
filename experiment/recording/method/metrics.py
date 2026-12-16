"""Compute observed audit outcomes and per-artifact verification costs from native transcripts."""
from archive import require
from suite_worker import native


def seconds(record):
    return record['elapsed_ns'] / 1e9


def sum_seconds(values):
    # Match the lab's Python 3.9 left-to-right addition on every replay interpreter.
    elapsed = 0
    for value in values:
        elapsed += value
    return elapsed


def optional(path):
    return native.load(path) if path.is_file() else {}


def audits(run, name, info):
    area = run/'candidate-audit'
    deep = optional(area/'native-summary.json')
    fixed = {k: native.load(area/name/k/'audit.json') for k in deep.get('fixed', {})}
    parser = optional(area/'parser-replay.json')
    proof = optional(area/'proof-outcomes.json').get('arms', {})
    traces = optional(run/'traces/summary.json').get('arms', {})
    abi = optional(run/'abi/checks.json').get('checks', {})
    api = {}
    if name == 'csparse-dfs':
        api = {k: (v['passed'], sum_seconds(seconds(x) for x in v['cases'].values()))
               for k,v in optional(run/'invalid-api/checks.json').get('checks', {}).items()}
    if name == 'mini-gmp-addmul':
        api = {k: (v['passed'], seconds(v['execution'])) for k,v in optional(run/'overlap-api/checks.json').get('checks', {}).items()}
    if name == 'croaring-search':
        api = {k: (v['passed'], seconds(v)) for k,v in optional(run/'high-insertions.json').get('variants', {}).items()}
    result = {}
    for label, check in info['checks'].items():
        g = check.get('gates', {}); ordinary = g.get('ordinary', {}); row = {}
        row['ordinary'] = ordinary.get('passed')
        row['ordinary_s'] = seconds(ordinary) if ordinary else None
        row['basic_gate'] = check['status']
        row['deep_cases'] = 0
        row['deep_native'] = None
        row['parser_replay'] = None
        row['abi'] = abi.get(label, {}).get('passed')
        row['supplement'] = api.get(label, (None, 0))[0]
        details = {k: seconds(g[k]) for k in ('audit','memory','witness','memcheck','callgrind') if k in g}
        if label in abi: details['abi'] = sum_seconds(seconds(x) for x in abi[label]['stages'].values())
        if label in api: details['supplement'] = api[label][1]
        if label in deep.get('arms', ()):
            row['native_suite_outcomes'] = {suite:values[label] for suite,values in deep['fixed'].items()}
            row['deep_native'] = all(row['native_suite_outcomes'].values())
            row['deep_cases'] = sum(x['cases'] for x in fixed.values())
            details['deep_native'] = sum_seconds(seconds(b['arms'][label]) for rec in fixed.values() for b in rec['batches'])
            details['deep_memcheck'] = sum_seconds(seconds(rec['memory']['arms'][label]) for rec in fixed.values())
            if parser:
                require(len(parser)==3, 'missing parser seed')
                calls = [r for seed in parser.values() for r in seed['arms'][label]]
                row['parser_schedules'] = sum(seed['schedules'] for seed in parser.values())
                row['parser_batches_failed'] = sum(not r['passed'] for r in calls)
                row['parser_replay'] = all(r['passed'] for r in calls)
                details['parser_replay'] = sum_seconds(map(seconds, calls))
        coverage = traces.get(label, {})
        row['coverage_complete'] = coverage.get('complete')
        row['unreached_changes'] = len(coverage['unreached_changed_offsets']) if coverage else None
        if coverage:
            row['unreached_instructions'] = coverage.get('instructions',{})
            row['changed_instructions'] = len(coverage['changed_offsets'])
            details['edit_traces'] = sum_seconds(seconds(r) for r in coverage['tests'].values())
            details['additional_traces'] = sum_seconds(seconds(r) for r in coverage.get('additional_tests', {}).values())
        verdict = proof.get(label, {})
        row['proof'] = verdict.get('status')
        if verdict:
            row['proof_domain_cases'] = verdict.get('domain_cases')
            row['proof_open_shapes'] = verdict.get('open_cases')
            row['proof_reason'] = verdict.get('reason')
            induction=verdict.get('full_range_induction',{})
            if induction:
                row['full_range_induction'] = induction.get('status')
                row['induction_open_queries'] = [{k:q[k] for k in ('name','phase','expected','z3','cvc5')} for q in induction.get('obligations',[]) if q['expected']!=q['z3'] or q['expected']!=q['cvc5']]
                row['induction_diagnostics'] = induction.get('phase_errors') or induction.get('reason')
        if 'elapsed_s' in verdict: details['proof'] = verdict['elapsed_s']
        row['deep_observed_s'] = sum_seconds(details.values()) if details else None
        row['verification_observed_s'] = row['ordinary_s'] + sum_seconds(details.values()) if ordinary else None
        row['verification_components'] = details
        if label in info['controls']:
            row['status'] = 'compiler control'
        elif not row['ordinary']:
            row['status'] = check['status']
        elif check['status'].endswith('_failed') or any(row[k] is False for k in ('abi','supplement','deep_native','parser_replay')):
            row['status'] = 'native mismatch'
        elif check['status']=='passed' and row['abi'] and row['deep_native'] and row['coverage_complete'] and row['proof'] in ('passed','not_applicable') and (name!='jsmn' or row['parser_replay']) and (name not in ('csparse-dfs','mini-gmp-addmul','croaring-search') or row['supplement']):
            row['status'] = 'verified'
        else:
            row['status'] = 'inconclusive'
        result[label] = row
    return result
