"""Native correctness gates and paired screen/holdout measurements for this workload."""
from difflib import SequenceMatcher
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time

import bench
import native
import timing
import request
import assembly as gas
import audit


def digest_text(text):
    return hashlib.sha256(text.encode()).hexdigest()


def corpora(folder, run, spec):
    dest = run / 'corpus'
    if not (dest/'ordinary.in').exists():
        with tempfile.TemporaryDirectory(dir=run) as tmp:
            staged = Path(tmp) / 'corpus'
            subprocess.run([sys.executable, folder / 'corpus.py', '--out', staged], check=True, timeout=900)
            if dest.exists():
                # A published run can retain just the compact generator manifest.
                for file in dest.iterdir():
                    bench.require((staged/file.name).is_file() and native.digest(file) == native.digest(staged/file.name),
                                  f'archived corpus metadata mismatch: {file.name}')
                for file in staged.iterdir():
                    if not (dest/file.name).exists():
                        file.replace(dest/file.name)
            else:
                staged.rename(dest)
    names = ['ordinary', 'audit', 'memory', 'witness',
             *(p+'-'+m for p in bench.SEEDS for m in spec['mixes'])]
    pairs = {key: native.paths(dest, key) for key in names}
    hashes = {key: {f'{role}_{field}': value for role, path in zip(('input','output'), pair)
                    for field, value in [('sha256', native.digest(path)), ('bytes', path.stat().st_size)]}
              for key, pair in pairs.items()}
    data = {'generator_sha256': native.digest(folder/'corpus.py'), 'streams': hashes}
    manifest = dest/'manifest.json'
    if manifest.exists():
        data['generator_manifest_sha256'] = native.digest(manifest)
    frozen = run/'corpus-hashes.json'
    if frozen.exists():
        bench.require(native.load(frozen) == data, 'frozen corpus mismatch')
    else:
        native.dump(frozen, data)
    return pairs


def verify_build(folder, run):
    build = run/'build'
    manifest = native.load(build/'manifest.json')
    for name, sha in manifest['sha256'].items():
        bench.require(native.digest(build/name) == sha, f'frozen build changed: {name}')
    for name, sha in manifest['sources'].items():
        bench.require(native.digest(folder/name) == sha, f'frozen source changed: {name}')
    return manifest


def verify_slot(run, spec, label):
    slot = run/label
    body, plan, attempt, receipt = [native.load(slot/n) for n in ('request.json','plan.json','attempt.json','receipt.json')]
    system, listing, entry, _ = bench.prompts.interface(run, spec, label)
    bench.require(native.digest(slot/'request.json') == plan['request_sha256'] == attempt['request_sha256'] == receipt['request_sha256'], 'request hash mismatch')
    bench.require(body['model'] == receipt['model_requested'] == request.MODEL_IDS[label] and
                  body['reasoning'] == request.MATCHED_REASONING and body['max_output_tokens'] == receipt['max_output_tokens'] == 128000 and
                  body['metadata'] == receipt['metadata'] and body['metadata']['experiment'] == plan['experiment'] and
                  body['metadata']['run'] == receipt['client_request_id'] == plan['client_request_id'], 'request settings mismatch')
    bench.require(plan['functions'] == [entry] and plan['answer_format'] == 'functions' and
                  body['instructions'] == system.read_text() and body['input'] == listing.read_text() and
                  plan['system_sha256'] == digest_text(body['instructions']) and plan['input_sha256'] == digest_text(body['input']), 'prompt mismatch')
    request.verify_response_settings(receipt, label)
    if receipt.get('response_id'):
        bench.require(receipt['response_id'] == native.load(slot/'response-id.json')['response_id'], 'response ID mismatch')
    if receipt['status'] != 'solution':
        bench.require(receipt['status'] not in ('queued','in_progress','ready_to_poll'), 'pending model')
        return receipt, None
    details, answer = request.decode_functions((slot/'response.txt').read_text(), [entry])
    bench.require(receipt['model_returned'] == body['model'] and details['status'] == 'solution' and
                  details['assembly_sha256'] == receipt['assembly_sha256'] and answer == native.load(slot/'solution.json'), 'response mismatch')
    return receipt, answer['functions'][entry]


def materialize(run, dest, spec, manifest, assembly, label=None):
    start = time.monotonic()
    dest.mkdir()
    name = spec['symbol']
    imports = spec.get('model_symbols', []) + ['__stack_chk_fail']
    bare = bench.prompts.condition(label) == 'bare'
    aliases = bench.prompts.aliases(spec) if bare else {}
    entry = aliases.get(name, name)
    contract = {'functions': {entry: {'symbol': name,'hidden': False}}, 'imports': [aliases.get(n, n) for n in imports]}
    src, obj, exe = dest/'target.s', dest/'target.o', dest/'candidate.bin'
    source = gas.replacement_source(assembly, entry, contract, allowed_ops=bench.permitted(spec))
    src.write_text(gas.neutralize(source, {aliases[n]: n for n in imports if n in aliases}))
    gas.run(['as', *gas.ASFLAGS, '-o',obj,src], limited=True)
    bench.require(set(gas.symbols(obj)) == {name}, 'unexpected text symbols')
    undefined = {line.split()[-1] for line in gas.run(['nm','-u',obj]).splitlines() if line.strip()}
    bench.require(undefined <= set(imports), f'undeclared references: {sorted(undefined-set(imports))}')
    if spec.get('isa') == 'scalar':
        listing = gas.run(['objdump','-dzw','-M','intel','--no-show-raw-insn',obj])
        bench.require(not gas.VECTOR_REG.search(listing), 'scalar object contains vector registers')
    fixed = [run/'build'/n for n in manifest['fixed']]
    bench.link([*fixed,obj], exe, spec)
    abi = native.elf_contract(exe)
    bench.require(all(abi.values()), f'ELF contract mismatch: {abi}')
    address, size = gas.symbols(Path(str(exe)+'.full'))[name]
    bench.require(size > 0, 'empty target function')
    result = {'sha256':native.digest(exe), 'assembly_sha256':digest_text(assembly), 'object_sha256':native.digest(obj),
              'fixed_objects':{p.name:native.digest(p) for p in fixed}, 'seconds':time.monotonic()-start,
              'elf_contract':abi, 'address':address,'text_bytes':size,'file_bytes':exe.stat().st_size,'asflags':gas.ASFLAGS}
    native.dump(dest/'materialization.json', result)
    return exe, result


def coverage(original, exe, name, profile):
    _addr, _offsets, old = audit.layout(original, name)
    addr, offsets, new = audit.layout(Path(str(exe)+'.full'), name)
    reached = {pc-addr for pc in audit.trace_points(profile)} & set(offsets)
    changed = set()
    for tag, _i, _j, k, l in SequenceMatcher(None, old, new, autojunk=False).get_opcodes():
        if tag != 'equal':
            changed.update(offsets[k:l])
    return {'instructions':len(offsets), 'reached':len(reached), 'changed':len(changed),
            'changed_reached':len(changed & reached), 'reached_offsets':sorted(reached),
            'changed_reached_offsets':sorted(changed & reached),'profile_sha256':native.digest(profile)}


def check(exe, label, original, spec, pairs, out):
    folder = out/label
    folder.mkdir()
    gates = {}
    for phase in ('ordinary','audit','memory','witness'):
        row = audit.checked_execution(exe, pairs[phase], folder)
        gates[phase] = row
        if phase == 'ordinary':
            native.dump(folder/'ordinary.json', row)
        if not row['passed']:
            return {'status':phase+'_failed', 'gates':gates}
    for phase, mode in [('memory','memcheck'),('witness','callgrind')]:
        if mode == 'callgrind' and label in bench.prompts.SLOTS + bench.prompts.HISTORICAL:
            # Trace candidates after timing, in the dedicated diagnostic stage.
            return {'status':'passed', 'gates':gates}
        dest = folder/mode
        dest.mkdir()
        row = audit.instrument(exe, pairs[phase], mode, dest)
        gates[mode] = row
        if not row['passed']:
            if row.get('diagnostic') and row.get('returncode') not in (86,87,128+11,-11):
                raise RuntimeError(f'{label} {mode} instrument error: {row}')
            return {'status':mode+'_failed', 'gates':gates}
    info = coverage(original, exe, spec['symbol'], dest/'profile.callgrind')
    gates['coverage'] = info
    return {'status':'passed','gates':gates}


def per_mix(summary, samples):
    cells = {}
    for line in samples.read_text().splitlines():
        row = json.loads(line)
        if row['phase'] == 'timed' and row['status'] == 'pass':
            key = (row['variant'],row['input'])
            values = cells.setdefault(key,{})
            bench.require(row['block'] not in values, 'duplicate timing block')
            values[row['block']] = row['elapsed_ns']
    for label, refs in summary['speedups'].items():
        for ref, overall in refs.items():
            intervals = {}
            for mix, estimate in overall['by_input'].items():
                data = {key:{mix:[cells[key,mix][b] for b in range(summary['blocks'])]} for key in (label,ref)}
                value = timing._speedup(data,label,ref,summary['seed']+1,summary['bootstrap_draws'])
                bench.require(value['by_input'][mix] == estimate, 'paired reconstruction failed')
                intervals[mix] = value['ci95']
            overall['by_input_ci95'] = intervals


def assess(folder, run, spec, cpu, command):
    manifest = verify_build(folder, run)
    pairs = corpora(folder, run, spec)
    controls = list(manifest['median_seconds'])
    models = {} if command == 'rehearse' else {label:verify_slot(run,spec,label) for label in bench.prompts.slots(run)}
    blocks = native.load(run/'design.json')['blocks']
    out = run/{'assess':'comparison','rehearse':'rehearsal','replay':'replay'}[command]
    gas.fresh(out)
    host = native.host(cpu)
    native.dump(out/'host.json',host)
    exes = {label:run/'build'/label for label in controls}
    checks, materials = {}, {}
    original = run/'build'/'O0.full'
    with tempfile.TemporaryDirectory(dir=out) as tmp:
        wrong = Path(tmp)/'wrong.out'
        buf = bytearray(pairs['ordinary'][1].read_bytes())
        buf[-1] ^= 1
        wrong.write_bytes(buf)
        negative = audit.checked_execution(exes['O0'], (pairs['ordinary'][0],wrong), Path(tmp))
        bench.require(negative['status'] == 'wrong_output', 'negative oracle control failed')
    materialization_times = {}
    for label,(receipt, assembly) in models.items():
        if assembly is None:
            checks[label] = {'status':receipt['status'],'details': receipt.get('details',receipt.get('diagnostic'))}
            continue
        started = time.monotonic()
        try:
            exe, mat = materialize(run,out/(label+'-candidate'),spec,manifest,assembly,label)
        except ValueError as exc:
            materialization_times[label] = time.monotonic() - started
            checks[label] = {'status':'assembly_failed','diagnostic':str(exc)}
            continue
        materialization_times[label] = mat['seconds']
        exes[label] = exe
        materials[label] = mat
    if models:
        native.dump(out/'materialization-times.json', materialization_times)
    gate_folder = out/'checks'
    gate_folder.mkdir()
    for label, exe in exes.items():
        checks[label] = check(exe,label,original,spec,pairs,gate_folder)
        if label in controls and checks[label]['status'] != 'passed':
            native.dump(out/'control-failure.json',{'label':label,**checks[label]})
            raise RuntimeError(f'{label} control failed {checks[label]["status"]}. See {out}/control-failure.json')
    if command == 'assess':
        subprocess.run([sys.executable, '-B', folder.parents[1]/'validation/behavior_check.py',
                        'score', run, spec['name']], check=True)
        outcomes = native.load(out/'behavior/results.json')
        for label in materials:
            if checks[label]['status'] == 'passed' and not outcomes[label]['passed']:
                checks[label]['status'] = 'behavior_failed'
    native.dump(out/'checks.json',checks)
    commands = {key:native.launch(exe) for key,exe in exes.items() if checks[key]['status'] == 'passed'}
    if command == 'rehearse':
        commands = {'A':commands['O3'],'B':commands['O3']}
    scores = {}
    for phase,seed in bench.SEEDS.items():
        directory = out/phase
        inputs = {mix:pairs[phase+'-'+mix] for mix in spec['mixes']}
        result = timing.run_timing(commands, inputs, directory, blocks=blocks, seed=seed,
                                   cpu=cpu,reference_labels=tuple(commands))
        for label, failure in result['failures'].items():
            if label not in models:
                raise RuntimeError(f'{phase} timing control failed for {label}: {failure}')
            checks[label].update(status=phase+'_failed',timing_failure=failure)
        per_mix(result, directory/'samples.jsonl')
        native.dump(directory/'timing.json',result)
        scores[phase] = result['speedups']
        commands = {k:v for k,v in commands.items() if k not in result['failures']}
    for label in models:
        if checks[label]['status'] == 'passed':
            checks[label]['qualified_vs_O0'] = all(scores[p][label]['O0']['ci95'][0] > 1.02 for p in bench.SEEDS)
            checks[label]['qualified_vs_O3'] = all(scores[p][label]['O3']['ci95'][0] > 1.02 for p in bench.SEEDS)
    data = {'workload':spec['name'], 'status':'completed','mode':command,'symbol':spec['symbol'],'mixes':spec['mixes'],
            'host':host,'controls':controls,'blocks':blocks,'seeds':bench.SEEDS,'negative_control':negative,
            'checks':checks,'materialization':materials,'timings':{p:p+'/timing.json' for p in bench.SEEDS},
            'manifest_sha256':native.digest(run/'build/manifest.json'),'corpus_sha256':native.digest(run/'corpus-hashes.json')}
    native.dump(out/'assessment.json',data)
    return {'workload':spec['name'],'mode':command,'status':'completed','arms':{k:v['status'] for k,v in checks.items()}}
