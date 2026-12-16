"""List target SSE instructions at addresses reached by each archived Callgrind witness."""
import argparse
import json
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT.parents[1]/'harness'))
import audit
import native


def summarize(run, objdump):
    info = native.load(run/'comparison/assessment.json')
    name = info['symbol']
    records = {}
    for label in ('O0','O3', *info['materialization']):
        if info['checks'][label]['status'] != 'passed':
            continue
        full = run/'build'/(label+'.full') if label in ('O0','O3') else run/'comparison'/(label+'-candidate')/'candidate.bin.full'
        profile = run/'comparison/checks'/label/'callgrind/profile.callgrind'
        reached = audit.trace_points(profile)
        llvm = 'LLVM' in subprocess.check_output([objdump,'--version'],text=True)
        symbol_flag = ('--disassemble-symbols=' if llvm else '--disassemble=') + name
        output = subprocess.check_output([objdump,'-d','-M','intel','--no-show-raw-insn',symbol_flag,full],text=True)
        instructions = {int(pc,16):line for pc,line in re.findall(r'^\s*([\da-fA-F]+):\s+(\S[^\n]*)$',output,re.MULTILINE)}
        pcs = sorted(reached & instructions.keys())
        if len(pcs) != info['checks'][label]['gates']['coverage']['reached']:
            raise ValueError(f'linked instruction witness disagrees for {label}')
        records[label] = {'full_elf_sha256':native.digest(full),'profile_sha256':native.digest(profile),
                          'reached_target_xmm_instruction_sites':{format(pc,'x'):instructions[pc] for pc in pcs if re.search(r'\bxmm\d+\b',instructions[pc])}}
    return {'symbol':name,'profile_input':'witness','method':'Linked ELF instruction starts intersected with direct Callgrind Ir positions.','variants':records}


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--run',required=True,type=Path)
    p.add_argument('--out',required=True,type=Path)
    p.add_argument('--objdump',default='objdump',help='GNU or LLVM objdump with x86-64 ELF support')
    args = p.parse_args()
    result = summarize(args.run.resolve(),args.objdump)
    with args.out.open('x') as f:
        json.dump(result,f,indent=2); f.write('\n')
