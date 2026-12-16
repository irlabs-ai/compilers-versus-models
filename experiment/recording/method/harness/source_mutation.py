"""Check a planted workload-specific C defect against independent expected outputs."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import tempfile


def main(workload, label, relative_source, before, after):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--corpus', required=True, type=Path)
    parser.add_argument('--out', required=True, type=Path)
    args = parser.parse_args()
    spec = json.loads((workload / 'spec.json').read_text())
    cases = {}
    with tempfile.TemporaryDirectory() as temp:
        temp = Path(temp)
        copy = temp / 'mutated'
        shutil.copytree(workload, copy)
        source = copy / relative_source
        original = source.read_text()
        if original.count(before) != 1:
            raise ValueError(f'mutation does not identify one location in {relative_source}')
        source.write_text(original.replace(before, after))
        for variant, folder in [('baseline', workload), (label, copy)]:
            exe = temp / variant
            sources = [folder / name for name in ('driver.c', 'support.c', 'target.c') if (folder / name).exists()]
            subprocess.run(['gcc', '-std=gnu11', '-O2', '-fno-lto', *spec.get('cflags', []), *sources,
                            *spec.get('ldflags', []), '-o', exe], check=True)
            cases[variant] = {}
            for phase in ('ordinary', 'audit'):
                gold = (args.corpus / (phase + '.out')).read_bytes()
                with (args.corpus / (phase + '.in')).open('rb') as inputs:
                    result = subprocess.run([exe], stdin=inputs, capture_output=True, timeout=30)
                matches = result.returncode == 0 and not result.stderr and result.stdout == gold
                if result.returncode or result.stderr or matches != (variant == 'baseline'):
                    raise ValueError(f'unexpected mutation rehearsal result for {variant}/{phase}, exit {result.returncode}')
                cases[variant][phase] = {'matches': matches, 'returncode': result.returncode,
                                         'oracle_sha256': hashlib.sha256(gold).hexdigest(),
                                         'output_sha256': hashlib.sha256(result.stdout).hexdigest()}
    report = {'status': 'passed', 'mutation': label, 'source': relative_source, 'before': before,
              'after': after, 'cases': cases}
    args.out.write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
