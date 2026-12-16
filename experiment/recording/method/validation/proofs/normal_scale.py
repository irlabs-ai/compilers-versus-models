"""Prove binary64 normal-to-normal scaling for both exact optimized x86-64 artifacts."""
import argparse
import gzip
import hashlib
import logging
from pathlib import Path
import sys
import time

ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT))
import native
import symbolic
from proofs.crosscheck import solve as crosscheck


def check_arm(exe,meta,goals):
    import angr,claripy as c,z3
    proj=angr.Project(str(exe),auto_load_libs=False)
    obj=proj.loader.main_object;entry=obj.mapped_base+meta['address']-obj.linked_base
    if hashlib.sha256(proj.loader.memory.load(entry,meta['bytes'])).hexdigest()!=meta['sha256']:raise ValueError('scalbn entry')
    st=proj.factory.blank_state(addr=entry,add_options={angr.options.SYMBOL_FILL_UNCONSTRAINED_REGISTERS},remove_options=angr.options.resilience|{angr.options.LAZY_SOLVES,angr.options.UNICORN})
    def sym(n,width): return c.BVS(n,width,explicit_name=True)
    bits=sym('binary64',64); power=sym('signed_exponent',32); field=bits[62:52]
    # A signed 64-bit sum contains all possible mathematical exponent adjustments.
    total=c.ZeroExt(53,field)+c.SignExt(32,power);domain=c.And(c.UGE(field,1),c.ULE(field,2046),c.UGE(total,1),c.ULE(total,2046))
    want=c.Concat(bits[63:63],total[10:0],bits[51:0]);st.solver.add(domain)
    st.regs.xmm0=c.Concat(sym('xmm0_high',64),bits);st.regs.rdi=c.Concat(sym('rdi_high',32),power)
    st.regs.rsp=symbolic.STACK;st.memory.store(symbolic.STACK,c.BVV(symbolic.RETURN,64),endness='Iend_LE')
    saved={r:sym('entry_'+r,64) for r in symbolic.SAVED}
    for r,v in saved.items():setattr(st.regs,r,v)
    def read(s):
        addr=s.inspect.mem_read_address
        if not addr.concrete or addr.concrete_value!=symbolic.STACK or s.inspect.mem_read_length!=8:raise ValueError('unexpected data read')
    def write(s): raise ValueError('unexpected memory write')
    st.inspect.b('mem_read',when=angr.BP_BEFORE,action=read);st.inspect.b('mem_write',when=angr.BP_BEFORE,action=write)
    # The listed integer operations, integer SIMD moves/add/shift and RET cannot
    # modify MXCSR. Capstone decodes the exact single instruction executed per step.
    inert={'movq','movd','mov','movsxd','movzx','sar','sal','or','xor','sub','and','test','lea','jne','je','jb','jae','jge','jl','jmp','cmova','cmovb','neg','inc','nop','psllq','shr','shl','and','lea','dec','cmp','ja','jbe','add','paddq','ret'}
    pending=[st];paths=[];bad=[];wrong=[];visited={}
    while pending:
        cur=pending.pop()
        if cur.addr==symbolic.RETURN:
            path=c.And(*cur.solver.constraints);paths.append(path);actual=cur.regs.xmm0[63:0]
            bad.append(c.And(path,c.Or(actual!=want,cur.regs.rsp!=symbolic.STACK+8,*(getattr(cur.regs,r)!=v for r,v in saved.items()))));wrong.append(c.And(path,actual!=(want^1)));continue
        if not entry<=cur.addr<entry+meta['bytes'] or len(visited)>90:raise ValueError('unexpected control flow')
        ins=proj.factory.block(cur.addr,num_inst=1).capstone.insns[0].insn;visited[cur.addr-entry]=ins.mnemonic
        if ins.mnemonic not in inert:raise ValueError('unexpected instruction on normal path: '+ins.mnemonic)
        step=proj.factory.successors(cur,num_inst=1)
        if step.unconstrained_successors:raise ValueError('indirect successor')
        pending.extend(s for s in step.flat_successors if s.solver.satisfiable())
    if not paths:raise ValueError('no normal return')
    def solve(expr):
        z=z3.Solver();z.set(timeout=8000);z.add(c.backends.z3.convert(domain),c.backends.z3.convert(expr));data=z.to_smt2().encode();h=hashlib.sha256(data).hexdigest()
        (goals/(h+'.smt2.gz')).write_bytes(gzip.compress(data,mtime=0));return {'sha256':h,'z3':str(z.check()),'cvc5':crosscheck(data,8000)}
    return {'elf_sha256':native.digest(exe),'instructions':visited,'claim':solve(c.Or(~c.Or(*paths),*bad)),'control':solve(c.Or(*wrong))}

def run(root):
    import angr,claripy as c,z3
    logging.getLogger('angr').setLevel(logging.ERROR)
    folder=root/'normal-scale';folder.mkdir(exist_ok=True); goals=folder/'goals';goals.mkdir(exist_ok=True)
    entries_path=symbolic.cases.AUDIT_ROOT/'entrypoints.json'
    entries=native.load(entries_path)['musl-scalbn']
    rec={'checker_sha256':native.digest(Path(__file__)),'entries_sha256':native.digest(entries_path),
         'replay_sha256':native.digest(Path(__file__).with_name('crosscheck.py')),'tools':symbolic.check_tools(),'arms':{}}
    for a,meta in entries.items():
        exe=symbolic.cases.ARTIFACTS/(a+'.elf')
        started=time.monotonic()
        try: rec['arms'][a]=check_arm(exe,meta,goals)
        except (ValueError,TimeoutError,angr.errors.AngrError) as e: rec['arms'][a]={'elf_sha256':native.digest(exe),'reason':str(e)}
        rec['arms'][a]['elapsed_s']=time.monotonic()-started
    native.dump(folder/'normal.json',rec)

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('run',type=Path);run(parser.parse_args().run)
