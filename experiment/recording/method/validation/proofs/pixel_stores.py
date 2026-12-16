"""Check unresolved WebP layouts one committed pixel store at a time in the linked executable."""
import argparse
import gzip
import hashlib
import json
import logging
from pathlib import Path
import sys
import time

ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT))
import native
import symbolic


def check(project,entry,meta,shape,folder):
    import angr,claripy as c,z3
    from capstone.x86_const import X86_OP_MEM, X86_REG_RIP
    start=time.monotonic(); n,d=shape; src=symbolic.BASE+4*max(-d,0); dst=src+4*d
    stack=symbolic.STACK; ret=symbolic.RETURN; memory={}; progress=0; bad=[]; negative=None
    if n<=0: raise ValueError('expected a positive-count unresolved layout')
    state=project.factory.blank_state(addr=entry,add_options={angr.options.SYMBOL_FILL_UNCONSTRAINED_REGISTERS},remove_options=angr.options.resilience|{angr.options.LAZY_SOLVES,angr.options.UNICORN})
    def word(name,bits): return c.BVS(name,bits,explicit_name=True)
    def put(a,v): state.memory.store(a,v,endness='Iend_LE')
    for i,a in enumerate(range(min(src,dst),max(src,dst)+4*n,4)):
        memory[a]=word('initial_pixel_'+str(i),32); put(a,memory[a])
    saved={r:word('entry_'+r,64) for r in symbolic.SAVED}
    for r,v in saved.items():setattr(state.regs,r,v)
    state.regs.rsp=stack;put(stack,c.BVV(ret,64));state.regs.rdi=src;state.regs.rdx=dst
    state.regs.rsi=c.Concat(word('arg_high',32),c.BVV(n,32))
    def concrete(x):
        if isinstance(x,int): return x
        if not x.concrete: raise ValueError('symbolic memory address or width')
        return x.concrete_value
    literals=set()
    def on_read(st):
        a=concrete(st.inspect.mem_read_address);width=concrete(st.inspect.mem_read_length)
        if src<=a and a+width<=src+4*n or stack-256<=a and a+width<=stack+8: return
        section=project.loader.main_object.find_section_containing(a)
        if section and section.name=='.rodata' and not section.is_writable and a+width-1<=section.max_addr:
            ins=project.factory.block(st.scratch.ins_addr,num_inst=1).capstone.insns[0].insn
            if any(op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP and ins.address+ins.size+op.mem.disp==a for op in ins.operands):
                literals.add((a-project.loader.main_object.mapped_base,width));return
        raise ValueError('read outside permitted footprint')
    def on_write(st):
        nonlocal progress,negative
        a=concrete(st.inspect.mem_write_address);v=st.inspect.mem_write_expr;width=concrete(st.inspect.mem_write_length)
        if stack-256<=a and a+width<=stack:return
        if (a!=dst+progress*4 or a+width>dst+n*4 or width%4 or st.inspect.mem_write_endness!='Iend_LE'):
            raise ValueError('store order, size or endianness outside the cut proof')
        expected=[];fresh=[]
        for i in range(width//4):
            j=progress+i;pixel=memory[src+4*j];alpha,red,green,blue=[pixel.get_byte(t) for t in range(4)]
            result=c.Concat(alpha,red+green,green,blue+green);memory[dst+4*j]=result;expected.append(result)
        gold=c.Concat(*reversed(expected)) if len(expected)>1 else expected[0]
        path=c.And(*st.solver.constraints);bad.append(c.And(path,v!=gold))
        if negative is None:negative=c.And(path,v!=(gold^1))
        # An arbitrary shared committed value includes its real value. Substituting
        # it in both memories is a conservative cut, even when registers cache a pixel.
        for i in range(width//4):
            j=progress+i; free=word('committed_'+str(j),32);memory[dst+4*j]=free;fresh.append(free)
        st.inspect.mem_write_expr=c.Concat(*reversed(fresh)) if len(fresh)>1 else fresh[0];progress+=width//4
    state.inspect.b('mem_read',when=angr.BP_BEFORE,action=on_read);state.inspect.b('mem_write',when=angr.BP_BEFORE,action=on_write)
    blocks=0
    while state.addr!=ret:
        if not entry<=state.addr<entry+meta['bytes'] or blocks>=2000: raise ValueError('unsupported control flow')
        step=project.factory.successors(state)
        if step.unconstrained_successors or len(step.flat_successors)!=1: raise ValueError('requires a single feasible execution path')
        state=step.flat_successors[0];blocks+=1
    if progress!=n or negative is None: raise ValueError('incomplete destination')
    bad.extend([~c.And(*state.solver.constraints),state.regs.rsp!=stack+8,*(getattr(state.regs,r)!=v for r,v in saved.items())])
    def solve(expr):
        z=z3.Solver();z.set(timeout=5000);z.add(c.backends.z3.convert(expr));data=z.to_smt2().encode();h=hashlib.sha256(data).hexdigest()
        (folder/(h+'.smt2.gz')).write_bytes(gzip.compress(data,mtime=0));return {'z3':str(z.check()),'sha256':h}
    return {'shape':shape,'stores':len(bad)-len(saved)-2,'pixels':progress,'blocks':blocks,'literal_reads':sorted(literals),'claim':solve(c.Or(*bad)),
            'control':solve(negative),'elapsed_s':round(time.monotonic()-start,3)}


def run(root,arm):
    import angr
    logging.getLogger('angr').setLevel(logging.ERROR)
    root=root.resolve();folder=root/'pixel-proof'/arm;folder.mkdir(parents=True,exist_ok=True);goals=folder/'goals';goals.mkdir(exist_ok=True)
    base=native.load(root/'webp-green/symbolic/symbolic.json')['arms'][arm];meta=base['text'];exe=symbolic.cases.ARTIFACTS/(arm+'.elf')
    project=angr.Project(str(exe),auto_load_libs=False);obj=project.loader.main_object;entry=obj.mapped_base+meta['address']-obj.linked_base
    if hashlib.sha256(project.loader.memory.load(entry,meta['bytes'])).hexdigest()!=meta['sha256']:raise ValueError('wrong WebP target')
    records=[]
    for row in base['cases']:
        if row['answer']!='unknown':continue
        started=time.monotonic()
        try: result=check(project,entry,meta,row['shape'],goals)
        except (ValueError,TimeoutError,angr.errors.AngrError) as err:result={'shape':row['shape'],'reason':str(err),'elapsed_s':time.monotonic()-started}
        records.append(result)
    native.dump(folder/'stores.json',{'arm':arm,'elf_sha256':native.digest(exe),'checker_sha256':native.digest(Path(__file__)), 'tools':symbolic.check_tools(),'cases':records})
    print(arm,'store proof',[(r['shape'],r.get('claim',{}).get('z3',r.get('reason'))) for r in records],flush=True)

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('run',type=Path);parser.add_argument('arm',choices=symbolic.cases.ARMS);args=parser.parse_args();run(args.run,args.arm)
