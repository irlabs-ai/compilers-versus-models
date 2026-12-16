"""Check negative insertion results beyond signed-16 range, supplementing the fixed random corpus."""
import argparse
from array import array
from bisect import bisect_left
import hashlib
import json
from pathlib import Path
import struct
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[3]/'harness'))
import native
import audit


def high_insertions():
    if sys.byteorder != 'little':
        raise RuntimeError('the native evaluation requires little-endian x86-64')
    src, oracle = bytearray(), bytearray()
    smallest, calls = 0, 0
    keys = [32765, 32766, 32767, 32768, 32769, 49152, 65532, 65533, 65534, 65535]
    for absent in keys:
        data = array('H', (i for i in range(65536) if i != absent))
        src.extend(struct.pack('<III', len(data), len(keys), 1))
        src.extend(data.tobytes())
        src.extend(array('H', keys).tobytes())
        for key in keys:
            j = bisect_left(data, key)
            answer = j if j < len(data) and data[j] == key else -(j+1)
            oracle.extend(struct.pack('<i', answer))
            smallest = min(smallest, answer)
            calls += 1
    assert smallest == -65536
    return bytes(src), bytes(oracle), calls


if __name__ == '__main__':
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('--run', type=Path, required=True)
    cli.add_argument('--out', type=Path, required=True)
    args = cli.parse_args()
    run = args.run.resolve()
    info = json.loads((run/'comparison/assessment.json').read_text())
    targets = {label:run/'build'/label for label in info['controls']}
    for label in info['materialization']:
        if label in info['materialization']:
            targets[label] = run/'comparison'/(label+'-candidate')/'candidate.bin'
    data, expected, count = high_insertions()
    result = {'supplemental': True, 'lookup_count': count, 'source_sha256':native.digest(Path(__file__)),
              'input_sha256':hashlib.sha256(data).hexdigest(), 'output_sha256':hashlib.sha256(expected).hexdigest(), 'variants':{}}
    with tempfile.TemporaryDirectory() as temp:
        tmp = Path(temp)
        records, answer = tmp/'test.in', tmp/'test.out'
        records.write_bytes(data)
        answer.write_bytes(expected)
        for label, exe in targets.items():
            report = audit.checked_execution(exe, (records,answer), tmp)
            result['variants'][label] = {'elf_sha256':native.digest(exe), **report}
            if label in info['controls'] and not report['passed']:
                raise RuntimeError(f'control failed {label}')
    args.out.write_text(json.dumps(result,indent=2,sort_keys=True)+'\n')
