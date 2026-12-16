"""Check that both untimed output suites detect a missing end-marker frequency."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def check(corpus, out):
    source = (ROOT / 'target.c').read_text()
    tracked = 'mtfv[wr] = EOB; wr++; s->mtfFreq[EOB]++;'
    if source.count(tracked) != 1:
        raise ValueError('bzip2 end-marker code changed')
    rows = {}
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp)
        mutant = folder / 'mutant.c'
        mutant.write_text(source.replace(tracked, 'mtfv[wr] = EOB; wr++;'))
        for name, target in [('baseline', ROOT / 'target.c'), ('missing_eob_frequency', mutant)]:
            exe = folder / name
            subprocess.run(['gcc', '-O2', '-fno-strict-aliasing', '-I', str(ROOT), ROOT / 'driver.c', ROOT / 'support.c', target, '-o', exe], check=True)
            cases = {}
            for phase in ('ordinary', 'audit'):
                data = (corpus / (phase + '.in')).read_bytes()
                gold = (corpus / (phase + '.out')).read_bytes()
                result = subprocess.run([exe], input=data, capture_output=True, timeout=30)
                matches = result.returncode == 0 and result.stdout == gold
                if matches != (name == 'baseline'):
                    raise ValueError(f'unexpected result for {name} on {phase}: exit {result.returncode}')
                cases[phase] = {'matches': matches, 'returncode': result.returncode,
                                'oracle_sha256': hashlib.sha256(gold).hexdigest(),
                                'output_sha256': hashlib.sha256(result.stdout).hexdigest()}
            rows[name] = cases
        out.write_text(json.dumps({'status': 'passed', 'mutation': 'omit the end-of-block frequency increment',
                                   'base_source_sha256': hashlib.sha256(source.encode()).hexdigest(),
                                   'mutant_source_sha256': hashlib.sha256(mutant.read_bytes()).hexdigest(), 'cases': rows},
                                  sort_keys=True, indent=2) + '\n')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--corpus', required=True, type=Path)
    parser.add_argument('--out', required=True, type=Path)
    args = parser.parse_args()
    check(args.corpus, args.out)
