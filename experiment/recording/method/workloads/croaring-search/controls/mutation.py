"""Build a narrowly faulty benchmark-only control and check whether ordinary and audit detect it."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
NAME = 'croaring-search'
ORIGINAL = 'return middleIndex;'
REPLACEMENT = 'return (int16_t)middleIndex;'
FAULT = 'Narrow a successful match index to int16, incorrectly turning indices above 32767 into negative misses.'


def sha(data):
    return hashlib.sha256(data).hexdigest()


if __name__ == '__main__':
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('--corpus', type=Path, required=True)
    cli.add_argument('--out', type=Path, required=True)
    args = cli.parse_args()
    source = ROOT
    upstream = (source/'target.c').read_text()
    if upstream.count(ORIGINAL) != 1:
        raise ValueError('the source no longer matches the planted control')
    with tempfile.TemporaryDirectory() as temp:
        tmp = Path(temp)
        edited = upstream.replace(ORIGINAL, REPLACEMENT)
        (tmp/'mutant.c').write_text(edited)
        flags = ['gcc', '-O2', '-std=gnu11', '-march=x86-64', '-mtune=generic', '-fPIE', '-fno-lto', '-fstack-protector-strong']
        subprocess.run([*flags, source/'driver.c', tmp/'mutant.c', '-o', tmp/'mutant'], check=True)
        result = {'planted_defect': FAULT, 'source_sha256':sha(upstream.encode()), 'mutant_source_sha256':sha(edited.encode()),
                  'compiler':subprocess.check_output(['gcc','--version'], text=True).splitlines()[0],
                  'mutant_binary_sha256':sha((tmp/'mutant').read_bytes()), 'suites':{}}
        for case in ('ordinary','audit'):
            original = (args.corpus/(case+'.in')).read_bytes()
            expected = (args.corpus/(case+'.out')).read_bytes()
            run = subprocess.run([str(tmp/'mutant')], input=original, capture_output=True, timeout=60, check=True)
            mismatch = next((i for i, (a,b) in enumerate(zip(expected,run.stdout)) if a != b), None)
            if mismatch is None and len(expected) != len(run.stdout):
                mismatch = min(len(expected),len(run.stdout))
            result['suites'][case] = {'passed':run.stdout == expected, 'input_sha256':sha(original),
                'oracle_sha256':sha(expected), 'observed_sha256':sha(run.stdout), 'output_bytes':len(run.stdout), 'first_different_byte':mismatch}
        if not result['suites']['ordinary']['passed'] or result['suites']['audit']['passed']:
            raise RuntimeError('expected planted bug to pass ordinary and fail audit')
        args.out.write_text(json.dumps(result,indent=2,sort_keys=True)+'\n')
