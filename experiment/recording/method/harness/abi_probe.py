"""Exercise SysV preserved state across every ordinary and deeper-audit target call."""
import argparse
from pathlib import Path
import tempfile

import bench
import timing
import native
import assembly as gas
import audit

# Each eligible function takes at most six integer arguments and one XMM argument;
# no arguments are passed on the stack. The target's RAX and XMM0 results are kept.
WRAPPER = '''.intel_syntax noprefix
.text
.globl __wrap_TARGET
.type __wrap_TARGET,@function
__wrap_TARGET:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 8
    stmxcsr DWORD PTR [rsp]
    mov ebp, 0x7346a18b
    mov ebx, 0xb289f23a
    mov r12d, 0x67f05421
    mov r13d, 0xef87a9b3
    mov r14d, 0xab123d76
    mov r15d, 0xcfa638e1
    call __real_TARGET
    mov r10, rax
    pushfq
    pop r11
    test r11d, 0x400
    jnz .Lbad
    stmxcsr DWORD PTR [rsp+4]
    mov r11d, DWORD PTR [rsp+4]
    xor r11d, DWORD PTR [rsp]
    test r11d, 0xffc0
    jnz .Lbad
CHECKS
    mov rax, r10
    add rsp, 8
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret
.Lbad:
    mov edi, 86
    mov eax, 60
    syscall
    ud2
.size __wrap_TARGET,.-__wrap_TARGET
.section .note.GNU-stack,"",@progbits
'''
REGISTERS = [('rbp','0x7346a18b'),('rbx','0xb289f23a'),('r12','0x67f05421'),
             ('r13','0xef87a9b3'),('r14','0xab123d76'),('r15','0xcfa638e1')]


def probe(run, cpu, assessment_dir):
    assessment = native.load(run/assessment_dir/'assessment.json')
    build = run/'build'
    manifest = native.load(build/'manifest.json')
    symbol = assessment['symbol']
    out = run/('abi' if assessment_dir == 'comparison' else 'replay-abi')
    gas.fresh(out)
    changes = '\n'.join(f'    mov r11d, {v}\n    cmp {r}, r11\n    jne .Lbad' for r,v in REGISTERS)
    src = out/'wrapper.s'
    src.write_text(WRAPPER.replace('TARGET',symbol).replace('CHECKS',changes))
    controls, result = assessment['controls'], {}
    with tempfile.TemporaryDirectory(dir=out) as tmp:
        scratch = Path(tmp)
        obj = scratch/'wrapper.o'
        gas.run(['as',*gas.ASFLAGS,'-o',obj,src])
        targets = {c:build/(c+'.target.o') for c in controls}
        for label in bench.prompts.slots(run):
            if label in assessment['materialization']:
                targets[label] = run/assessment_dir/(label+'-candidate')/'target.o'
        for label,target in targets.items():
            exe = scratch/label
            args = ['gcc',*gas.LDFLAGS, '-Wl,--wrap='+symbol, *[build/p for p in manifest['fixed']],obj,target,
                    *manifest['spec'].get('ldflags',[]),'-o',exe]
            gas.run(args)
            stages = {}
            for phase in ('ordinary','audit'):
                row = audit.checked_execution(exe,native.paths(run/'corpus',phase),scratch)
                stages[phase] = row
            if label in controls:
                bench.require(all(x['passed'] for x in stages.values()), f'{label} ABI probe infrastructure failure {stages}')
            result[label] = {'passed':all(x['passed'] for x in stages.values()),'target_sha256':native.digest(target),'stages':stages}
        # A real register-clobbering mutation must hit the wrapper's distinct exit code on every benchmark.
        bad_src, bad_obj, bad_bin = scratch/'bad.s',scratch/'bad.o',scratch/'bad'
        bad_src.write_text(f'.text\n.globl {symbol}\n{symbol}:\n xor %rbx,%rbx\n ret\n.section .note.GNU-stack,"",@progbits\n')
        gas.run(['as',*gas.ASFLAGS,'-o',bad_obj,bad_src])
        gas.run(['gcc',*gas.LDFLAGS,'-Wl,--wrap='+symbol,*[build/p for p in manifest['fixed']],obj,bad_obj,
                 *manifest['spec'].get('ldflags',[]),'-o',bad_bin])
        negative = audit.native(bad_bin,native.paths(run/'corpus','ordinary'),scratch)
        bench.require(negative.get('returncode') == 86,'ABI negative control failed')
    native.dump(out/'checks.json',{'workload':assessment['workload'],'cpu':cpu,'checks':result,'negative_control':negative,
                                 'fields':['rbp','rbx','r12','r13','r14','r15','DF','MXCSR control bits 6..15'],
                                 'wrapper_sha256':native.digest(src)})
    print({k:v['passed'] for k,v in result.items()})


if __name__ == '__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--run',required=True,type=Path)
    p.add_argument('--cpu',type=int,default=1)
    p.add_argument('--assessment-dir',choices=('comparison','replay'),default='comparison')
    args=p.parse_args()
    gas.require_linux()
    with timing._pinned(args.cpu):
        probe(args.run.resolve(),args.cpu,args.assessment_dir)
