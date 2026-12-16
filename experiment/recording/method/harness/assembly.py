"""Baseline x86-64 assembly policy, object tools and compiler flags for this experiment."""
import json
import os
from pathlib import Path
import platform
import re
import resource
import subprocess
ROOT = Path(__file__).resolve().parent
SCALAR = set("""mov movabs movzx movsx movsxd lea add adc sub sbb mul imul div idiv
    inc dec neg not and or xor test cmp bswap bt bsf bsr shl shr sal sar rol ror
    rcl rcr shld shrd cdq cqo cwd cwde cdqe cbw nop""".split())
VECTOR = set("""movd movq movdqa movdqu movaps movups movapd movupd movhlps movlhps
    movhps movlps movhpd movlpd movmskps movmskpd pmovmskb
    paddb paddw paddd paddq paddsb paddsw paddusb paddusw psubb psubw psubd psubq
    psubsb psubsw psubusb psubusw pand pandn por pxor psadbw pmaddwd pmullw
    pmulhw pmulhuw pmuludq pavgb pavgw pmaxub pminub pmaxsw pminsw pcmpeqb
    pcmpeqw pcmpeqd pcmpgtb pcmpgtw pcmpgtd packsswb packssdw packuswb
    punpcklbw punpcklwd punpckldq punpcklqdq punpckhbw punpckhwd punpckhdq
    punpckhqdq pshufd pshufhw pshuflw shufps shufpd unpcklps unpckhps
    unpcklpd unpckhpd pextrw pinsrw psllw pslld psllq pslldq psrlw psrld
    psrlq psrldq psraw psrad xorps xorpd andps andpd orps orpd""".split())
CC = "a ae b be c e g ge l le na nae nb nbe nc ne ng nge nl nle no np ns nz o p pe po s z".split()
BRANCHES = {"jmp", "jrcxz", "jecxz"} | {"j" + c for c in CC}
OPS = SCALAR | VECTOR | {"cmov" + c for c in CC} | {"set" + c for c in CC}


def _limits():
    def limit(kind, ceiling):
        soft, hard = resource.getrlimit(kind)
        values = [x for x in (ceiling, soft, hard) if x != resource.RLIM_INFINITY]
        resource.setrlimit(kind, (min(values), hard))
    limit(resource.RLIMIT_CPU, 5)
    limit(resource.RLIMIT_FSIZE, 2 * 1024 * 1024)
    if platform.system() == "Linux":
        limit(resource.RLIMIT_AS, 512 * 1024 * 1024)
LDFLAGS = ['-pie', '-Wl,-z,relro,-z,now,-z,noexecstack,--build-id=none']
ASFLAGS = ['--64', '-march=generic64', '-mx86-used-note=no', '--fatal-warnings']
OPS_ALLOWED = OPS | BRANCHES | set('call ret push pop leave movbe xchg endbr64 '
                                     'punpckhqdq punpcklqdq pshuflw pshufhw '.split())
DATA_DIRS = {'.byte', '.word', '.short', '.long', '.quad'}
STACK_NOTE = re.compile(r'\.section\s+\.note\.GNU-stack\s*,\s*""\s*,\s*@progbits')
# GAS evaluates the expression; the scanner confines each operand to integer tokens.
INTEGER_TOKEN = re.compile(r'0[xX][0-9a-fA-F]+|[0-9]+|<<|>>|[()+*~^&| \t/%-]')
REPEAT_PREFIXES = {'rep', 'repe', 'repz', 'repne', 'repnz'}


def repeated_strings():
    operations = set()
    for prefix in REPEAT_PREFIXES:
        stems = ('movs', 'lods', 'stos') if prefix == 'rep' else ('cmps', 'scas')
        operations.update(f'{prefix} {stem}{size}' for stem in stems for size in 'bwdq')
    return operations


REPEATED_STRINGS = repeated_strings()
OPS_ALLOWED |= REPEATED_STRINGS
CFI = {'def_cfa', 'def_cfa_offset', 'adjust_cfa_offset', 'def_cfa_register', 'offset',
       'rel_offset', 'restore', 'remember_state', 'restore_state', 'same_value', 'undefined', 'register'}


def run(args, *, limited=False, cwd=ROOT):
    if os.getenv('BENCH_COMMAND_LOG'):
        with open(os.environ['BENCH_COMMAND_LOG'], 'a') as log:
            log.write(json.dumps({'cwd': str(cwd), 'argv': list(map(str, args))})+'\n')
    proc = subprocess.run([str(arg) for arg in args], cwd=cwd, stdin=subprocess.DEVNULL,
                          capture_output=True, text=True, timeout=45, env={**os.environ, 'LC_ALL': 'C'},
                          preexec_fn=_limits if limited else None)
    if proc.returncode:
        raise ValueError(f'{args[0]} failed ({proc.returncode}): {proc.stderr[-2400:]}')
    return proc.stdout


def read(path):
    return json.loads(path.read_text())


def dump(path, data):
    path.write_text(json.dumps(data, indent=2, sort_keys=True) + '\n')


def fresh(out):
    if out.exists() and any(out.iterdir()):
        raise ValueError(f'use a fresh directory: {out}')
    out.mkdir(parents=True, exist_ok=True)


def require_linux():
    if platform.system() != 'Linux' or platform.machine() != 'x86_64':
        raise ValueError('the benchmark builds require native x86-64 GNU/Linux')


def symbols(binary):
    result = {}
    for line in run(['nm', '-n', '-S', '--defined-only', binary]).splitlines():
        parts = line.split()
        if len(parts) == 4 and parts[2] in ('t', 'T'):
            result[parts[3]] = (int(parts[0], 16), int(parts[1], 16))
    return result


def neutralize(text, mapping):
    if not mapping:
        return text
    names = '|'.join(re.escape(name) for name in sorted(mapping, key=len, reverse=True))
    return re.sub(r'(?<![\w.])(' + names + r')(?![\w.])', lambda m: mapping[m[1]], text)


def numeric_tables(operands):
    for value in operands.split(','):
        if (not re.search(r'[0-9]', value) or INTEGER_TOKEN.sub('', value)
                or any(s in value for s in ('//', '/*', '*/'))):
            return False
    return True


def replacement_source(text, target, manifest, *, allowed_ops=None):
    if not text.isascii() or len(text) > 768000:
        raise ValueError('expected a plain ASCII assembly response within the response allowance')
    func = manifest['functions'][target]
    aliases = {ident: item['symbol'] for ident, item in manifest['functions'].items()}
    labels, lines = set(), []
    entry_seen, in_data, in_stack_note = False, False, False
    permitted = OPS_ALLOWED if allowed_ops is None else allowed_ops
    for num, raw in enumerate(text.splitlines(), 1):
        line = raw.partition('#')[0].strip()
        if not line:
            continue
        if STACK_NOTE.fullmatch(line):
            # The wrapper emits the identical non-executable stack declaration once.
            in_stack_note = True
            continue
        if in_stack_note:
            if line not in ('.text', '.section .rodata'):
                raise ValueError(f'line {num}: expected an empty GNU stack note')
            in_stack_note = False
        words = line.split(None, 1)
        if in_data and words[0] in DATA_DIRS:
            if len(words) != 2 or not numeric_tables(words[1]):
                raise ValueError(f'line {num}: expected a numeric table expression')
            lines.append(line)
            continue
        if not re.fullmatch(r'[a-zA-Z0-9_.,+:@\-*\[\]() \t]+', line):
            raise ValueError(f'line {num}: unexpected character')
        if line in ('.intel_syntax noprefix', '.cfi_startproc', '.cfi_endproc'):
            continue
        if line in (f'.globl {target}', f'.global {target}') or re.fullmatch(
                rf'\.(?:type\s+{target}\s*,\s*@function|size\s+{target}\s*,\s*\.\s*-\s*{target})', line):
            continue
        if line.endswith(':'):
            name = line[:-1]
            if name == target and not entry_seen and not in_data:
                entry_seen = True
                continue
            if not re.fullmatch(r'\.L[A-Za-z0-9_]+', name) or name in labels:
                raise ValueError(f'line {num}: invalid local label')
            labels.add(name)
        elif line == '.text':
            in_data = False
        elif line == '.section .rodata':
            in_data = True
        elif line.startswith('.'):
            name, args = words[0][1:], words[1] if len(words) == 2 else ''
            if name in ('p2align', 'balign') and re.fullmatch(r'[0-9]+', args):
                n = int(args)
                if not ((name == 'p2align' and 0 <= n <= 6) or (name == 'balign' and n in (1,2,4,8,16,32,64))):
                    raise ValueError(f'line {num}: unsupported alignment')
            elif not in_data and name.startswith('cfi_') and name[4:] in CFI:
                if not re.fullmatch(r'[a-zA-Z0-9, +\-]*', args):
                    raise ValueError(f'line {num}: invalid CFI operands')
            else:
                raise ValueError(f'line {num}: unsupported directive {name}')
        else:
            op = words[0].lower()
            if op in REPEAT_PREFIXES and len(words) == 2:
                op += ' ' + words[1].split(None, 1)[0].lower()
            operands = words[1:]
            if not entry_seen or in_data or op not in permitted:
                raise ValueError(f'line {num}: unsupported instruction or placement: {op}')
            if op in BRANCHES | {'call'}:
                dest = operands[0].removesuffix('@PLT').removesuffix('@plt') if operands else ''
                if not (re.fullmatch(r'\.L[A-Za-z0-9_]+', dest) or dest in aliases or dest in manifest['imports']):
                    raise ValueError(f'line {num}: use a direct named call/branch')
        lines.append(neutralize(line, aliases))
    if not entry_seen:
        raise ValueError(f'missing {target}: label')
    sym = func['symbol']
    return (f'.intel_syntax noprefix\n.text\n.globl {sym}\n' + (f'.hidden {sym}\n' if func['hidden'] else '') +
            f'.type {sym},@function\n{sym}:\n.cfi_startproc\n' + '\n'.join(lines) +
            f'\n.text\n.cfi_endproc\n.size {sym},.-{sym}\n.section .note.GNU-stack,"",@progbits\n')
SCALAR_FLAGS = ['-fno-tree-loop-vectorize','-fno-tree-slp-vectorize','-mno-mmx','-mno-sse','-mno-sse2']
SCALAR_OPS = SCALAR | BRANCHES | REPEATED_STRINGS | {'cmov'+cc for cc in CC} | {'set'+cc for cc in CC} | {'call','ret','push','pop','leave','xchg'}
VECTOR_REG = re.compile(r'\b(?:(?:[xyz]mm|mm|k)[0-9]+|st(?:\([0-7]\))?)\b', re.I)
