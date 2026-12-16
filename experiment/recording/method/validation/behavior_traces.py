"""Identify legal bzip2 reserve blocks that exercise previously unseen instructions."""

from pathlib import Path
import tempfile

import audit
from behavior_cases import trace_block
import native
from verify_native import raw, require


def reserve_traces(run, measure):
    area = run/'behavior/reserve'
    traces = run/'traces/summary.json'
    subjects = native.load(traces)['arms'] if traces.is_file() else {}
    trials = native.load(area/'observations.json')['batches']
    material = native.load(run/'comparison/assessment.json')['materialization']
    root = area/'traces'
    if measure:
        root.mkdir(exist_ok=True)
    results = {}
    for arm, trace in subjects.items():
        gaps = set(trace['unreached_changed_offsets'])
        if not gaps:
            continue
        exe = run/'comparison'/(arm+'-candidate')/'candidate.bin'
        require(native.digest(exe) == material[arm]['sha256'] == trace['elf_sha256'], 'reserve trace target')
        results[arm] = found = {}
        for i, batch in enumerate(trials):
            folder = area/str(i)
            data = raw(folder, batch['input'])
            if not trace_block(data) or not batch['arms'][arm]['passed']:
                continue
            directory = root/arm/str(i)
            if measure and not (directory/'result.json').is_file():
                directory.parent.mkdir(exist_ok=True, parents=True)
                with tempfile.TemporaryDirectory(dir=directory.parent) as tmp:
                    staging = Path(tmp)/'trace'
                    staging.mkdir()
                    pair = Path(tmp)/'block.in', Path(tmp)/'block.out'
                    pair[0].write_bytes(data)
                    pair[1].write_bytes(raw(folder, batch['expected']))
                    audit.instrument(exe, pair, 'callgrind', staging)
                    staging.rename(directory)
            result = native.load(directory/'result.json')
            hits = []
            if result['passed']:
                require(result['returncode'] == 0 and not result['stderr_bytes'] and
                        result['stdout_sha256'] == batch['expected']['sha256'], 'reserve trace output')
                address = material[arm]['address']
                observed = {pc-address for pc in audit.trace_points(directory/'profile.callgrind')}
                hits = sorted(gaps & observed)
                gaps.difference_update(hits)
            found[str(i)] = {'input_sha256': batch['input']['sha256'], 'new_offsets': hits,
                             'trace_passed': result['passed']}
            if not gaps:
                break
    path = area/'trace-results.json'
    if measure:
        native.dump(path, results)
    else:
        require(native.load(path) == results, 'reserve trace differs from raw profiles')
