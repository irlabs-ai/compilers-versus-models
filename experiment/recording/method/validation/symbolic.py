"""Bounded translation validation of exact linked routine bytes using angr/VEX, Claripy and Z3."""
import gzip
import hashlib
from importlib.metadata import version
import json
import logging
import time

import cases
import native

STACK=0x7ffeffff0000
RETURN=0x88880000
BASE=0x100000004
SAVED=('rbx','rbp','r12','r13','r14','r15')
WORKS=('webp-green','croaring-search','mini-gmp-addmul')


def domains(w):
    if w=='webp-green':
        for n in (-2147483648,-1,0,1,2,3,4,7,8,15,16,17,31,32,33,63,64,65):
            offsets=range(-n-1,n+2) if 0<n<=8 else sorted({0,1,2,3,4,5,-1,-2,-3,-4,n,-n}) if n>0 else [0,1]
            for d in offsets: yield (n,d)
    elif w=='croaring-search':
        for n in range(10):
            for rank in range(n+1):
                yield (n,rank,False)
                if rank<n: yield (n,rank,True)
    else:
        for n in (1,2):
            for offset in range(n+1):
                for multiplier in ([None] if n==1 else [0,1,(1<<64)-1]): yield (n,offset,multiplier)


def check_tools():
    import angr, claripy, z3
    return {k:version(k) for k in ('angr','pyvex','archinfo','claripy','capstone','z3-solver')}


def measure(work,arm,project,entry,shape,folder,negative=False):
    import angr, claripy as c, z3
    start=time.monotonic(); state=project.factory.blank_state(addr=entry,
        add_options={angr.options.SYMBOL_FILL_UNCONSTRAINED_REGISTERS},
        remove_options=angr.options.resilience|{angr.options.LAZY_SOLVES,angr.options.UNICORN})
    def sym(name,width): return c.BVS(name,width,explicit_name=True)
    def bv(value,width): return c.BVV(value % (1<<width),width)
    def put(addr,val): state.memory.store(addr,val,endness='Iend_LE')
    def get(st,addr,size): return st.memory.load(addr,size,endness='Iend_LE',inspect=False,disable_actions=True)
    def intarg(n,name): return c.Concat(sym(name+'_unspecified_high',32),bv(n,32))
    state.regs.rsp=bv(STACK,64); put(STACK,bv(RETURN,64)); preserved={}
    for reg in SAVED:
        preserved[reg]=sym('entry_'+reg,64); setattr(state.regs,reg,preserved[reg])
    assume=[]; outputs=[]; regs=[]; reads=[]; writes=[]
    if work=='webp-green':
        n,d=shape; count=max(n,0); src=BASE+4*max(-d,0); dst=src+4*d
        addr=BASE-4; end=max(src,dst)+4*count+4
        memory={a:sym(f'pixel_{(a-addr)//4}',32) for a in range(addr,end,4)}
        for a,v in memory.items(): put(a,v)
        for i in range(count):
            v=memory[src+4*i]; alpha,red,green,blue=[v.get_byte(k) for k in range(4)]
            memory[dst+4*i]=c.Concat(alpha,red+green,green,blue+green)
        outputs=list(memory.items()); reads=[(src,src+4*count)]; writes=[(dst,dst+4*count)]
        state.regs.rdi=src; state.regs.rsi=intarg(n,'count'); state.regs.rdx=dst
    elif work=='croaring-search':
        n,rank,hit=shape; key=sym('key',16)
        table=[sym('word_'+str(i),16) for i in range(n)]
        for i,v in enumerate(table): put(BASE+2*i,v)
        assume.extend(c.ULT(x,y) for x,y in zip(table,table[1:]))
        if rank: assume.append(c.ULT(table[rank-1],key))
        if hit: assume.append(table[rank]==key)
        elif rank<n: assume.append(c.ULT(key,table[rank]))
        regs=[('eax',bv(rank if hit else ~rank,32))]; reads=[(BASE,BASE+2*n)]
        state.regs.rdi=BASE; state.regs.rsi=intarg(n,'length'); state.regs.rdx=c.Concat(sym('key_unspecified_high',48),key)
    else:
        n,gap,k=shape; base=BASE+4; vals=[sym(f'limb_{i}',64) for i in range(n+gap)]
        for i,v in enumerate(vals): put(base+8*i,v)
        k=sym('multiplier',64) if k is None else bv(k,64)
        carry=bv(0,64); after=vals.copy()
        for i in range(n):
            acc=c.ZeroExt(64,vals[i+gap])*c.ZeroExt(64,k)+c.ZeroExt(64,vals[i])+c.ZeroExt(64,carry)
            carry=acc[127:64]; after[i]=acc[63:0]
        outputs=[(base+i*8,v) for i,v in enumerate(after)]; regs=[('rax',carry)]
        reads=[(base,base+8*n),(base+8*gap,base+8*(gap+n))]; writes=[(base,base+8*n)]
        state.regs.rdi=base; state.regs.rsi=base+8*gap; state.regs.rdx=n; state.regs.rcx=k
    state.solver.add(*assume)
    if not state.solver.satisfiable(): raise ValueError('empty declared domain')
    def one(st,expr):
        if type(expr) is int: return expr
        if expr.concrete: return int(expr.concrete_value)
        vals=st.solver.eval_upto(expr,2)
        if len(vals)!=1: raise ValueError('ambiguous memory address or width')
        return vals[0]
    accesses={'read':0,'write':0}
    def monitor(st,kind):
        a=one(st,getattr(st.inspect,'mem_'+kind+'_address')); size=one(st,getattr(st.inspect,'mem_'+kind+'_length'))
        regions=reads if kind=='read' else writes
        # Only a small private stack frame and the return-slot read are permitted in addition to operands.
        if not any(s<=a and a+size<=e for s,e in [*regions,(STACK-256,STACK+(8 if kind=='read' else 0))]):
            raise ValueError(f'{kind} outside permitted memory: {a:#x}, {size} bytes')
        accesses[kind]+=1
    for kind in ('read','write'):
        state.inspect.b('mem_'+kind,when=angr.BP_BEFORE,action=lambda st,k=kind:monitor(st,k))
    # Check every feasible successor, including the data-dependent carry paths in GCC's mini-GMP.
    pending=[state]; finished=[]; steps=0; visited=set()
    while pending:
        current=pending.pop()
        if current.addr==RETURN:
            finished.append(current)
            continue
        if not entry<=current.addr<entry+project._audit_text_bytes: raise ValueError('control left the frozen routine')
        if steps>=2000 or time.monotonic()-start>90: raise TimeoutError('symbolic execution budget exceeded')
        visited.add(current.addr-entry)
        successors=project.factory.successors(current)
        if successors.unconstrained_successors: raise ValueError('unconstrained successor')
        feasible=successors.flat_successors
        if len(feasible)>1: feasible=[s for s in feasible if s.solver.satisfiable()]
        pending.extend(feasible); steps+=1
    if not finished: raise ValueError('no return reached')
    # A counterexample is either a legal entry state omitted by the paths, or a bad return on one path.
    paths=[]; errors=[]
    for ret in finished:
        path=c.And(*ret.solver.constraints); paths.append(path)
        differences=[ret.regs.rsp!=bv(STACK+8,64)]
        differences.extend(getattr(ret.regs,r)!=v for r,v in preserved.items())
        differences.extend(getattr(ret.regs,r)!=(v^1 if negative else v) for r,v in regs)
        for addr,v in outputs:
            expected=v^1 if negative and work=='webp-green' and addr==dst else v
            differences.append(get(ret,addr,len(v)//8)!=expected)
        errors.append(c.And(path,c.Or(*differences)))
    backend=c.backends.z3
    domain=[backend.convert(term) for term in assume]
    bad=backend.convert(c.Or(c.Not(c.Or(*paths)),*errors))
    def goal(conditions):
        solver=z3.Solver(); solver.set(timeout=20000); solver.add(*conditions)
        smt=solver.to_smt2().encode(); h=hashlib.sha256(smt).hexdigest(); dest=folder/(h+'.smt2.gz')
        if not dest.exists(): dest.write_bytes(gzip.compress(smt,mtime=0))
        return solver,h
    solver,concrete_hash=goal([*domain,bad]); h=concrete_hash; answer=None
    if work=='mini-gmp-addmul' and not negative:
        # Identical symbolic products can be replaced by arbitrary fresh words. UNSAT for
        # this larger domain implies UNSAT after substituting the actual products back.
        stack=[bad]; seen=set(); products={}; substitutions=[]
        while stack:
            term=stack.pop(); key=term.get_id()
            if key in seen: continue
            seen.add(key)
            if term.decl().kind()==z3.Z3_OP_BMUL and all(not z3.is_bv_value(x) for x in term.children()):
                factors=tuple(sorted(x.sexpr() for x in term.children()))
                group=(term.size(),factors)
                if group not in products: products[group]=z3.BitVec('abstract_product_'+str(len(products)),term.size())
                substitutions.append((term,products[group]))
            else: stack.extend(term.children())
        if substitutions:
            abstract,abstract_hash=goal([*domain,z3.substitute(bad,*substitutions)])
            abstract.set(timeout=3000)
            if abstract.check()==z3.unsat: solver,h,answer=abstract,abstract_hash,z3.unsat
    if answer is None: answer=solver.check()
    result={'shape':shape,'smt_sha256':h,'concrete_sha256':concrete_hash,'answer':str(answer),'blocks':steps,
            'paths':len(finished),'block_offsets':sorted(visited),'accesses':accesses,'elapsed_s':round(time.monotonic()-start,4)}
    if answer==z3.unknown: result['reason']=solver.reason_unknown()
    if answer==z3.sat: result['model']=str(solver.model())
    return result


def run(work,folder,selected=None):
    import angr
    logging.getLogger('angr').setLevel(logging.ERROR)
    folder.mkdir(exist_ok=True); goals=folder/'goals'; goals.mkdir(exist_ok=True); tools=check_tools()
    entries=json.loads((cases.AUDIT_ROOT/'entrypoints.json').read_bytes())[work]
    record=folder/'symbolic.json'
    report=native.load(record) if record.exists() else {'workload':work,'tools':tools,'arms':{}}
    if report['tools']!=tools or report['workload']!=work:raise ValueError('different solver environment or target')
    for arm in selected or cases.ARMS:
        elf=cases.ARTIFACTS/(arm+'.elf'); meta=entries[arm]
        if arm in report['arms']:
            if report['arms'][arm]['elf_sha256']!=native.digest(elf):raise ValueError('changed proof target')
            continue
        started=time.monotonic()
        project=angr.Project(str(elf),auto_load_libs=False)
        obj=project.loader.main_object; entry=obj.mapped_base+meta['address']-obj.linked_base
        text=project.loader.memory.load(entry,meta['bytes']); project._audit_text_bytes=len(text)
        if hashlib.sha256(text).hexdigest()!=meta['sha256']: raise ValueError('linked entry bytes changed')
        rows=[]; negative=None
        for shape in domains(work):
            begin=time.monotonic()
            try:
                row=measure(work,arm,project,entry,shape,goals)
                if negative is None and shape[0]>0 and row['answer']=='unsat':
                    negative=measure(work,arm,project,entry,shape,goals,negative=True)
                    if negative['answer']!='sat': raise RuntimeError('negative symbolic control failed')
            except (TimeoutError,ValueError,angr.errors.AngrError,angr.errors.SimOperationError) as e:
                row={'shape':shape,'answer':'unknown','reason':str(e),'elapsed_s':time.monotonic()-begin}
            rows.append(row)
        report['arms'][arm]={'elf_sha256':native.digest(elf),'text':meta,'negative':negative,'cases':rows,'elapsed_s':time.monotonic()-started}
        native.dump(folder/'symbolic.json',report)
        print(work,arm,'symbolic', {k:sum(x['answer']==k for x in rows) for k in ('unsat','sat','unknown')},flush=True)
    return report
