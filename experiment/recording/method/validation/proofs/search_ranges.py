"""Induction over candidate-specific search windows, checked against the final linked instructions."""
import ast
import gzip
import hashlib
import json
import logging
from importlib.metadata import version
import os
from pathlib import Path
import sys
import time

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import native
from symbolic import SAVED, STACK, check_tools
from proofs.crosscheck import solve as second_solver

CHECKER_SHA256 = native.digest(Path(__file__))
CROSSCHECK_SHA256 = native.digest(Path(sys.modules[second_solver.__module__].__file__))


def phased(project, entry, size, schema, phase, goals):
    import angr
    import claripy as c
    import z3
    begin=time.monotonic(); seq=0
    def symbol(name,width):return c.BVS(name,width,explicit_name=True)
    def bv(i):return c.BVV(i%(1<<64),64)
    def wide(x):return c.ZeroExt(64-len(x),x) if len(x)<64 else x
    n,r,key=wide(symbol('cardinality',32)),wide(symbol('insertion_index',32)),wide(symbol('key',16))
    present=c.BoolS('present',explicit_name=True);p=symbol('array_base',64)
    base,width=wide(symbol('window_offset',32)),wide(symbol('window_length',32))
    refs={'P':p,'N':n,'R':r,'K':key,'B':base,'L':width,'I':wide(symbol('probe_index',32))}
    domain=[c.ULE(n,65536),c.ULE(r,n),c.Or(~present,c.ULT(r,n)),c.ULE(r,key),c.ULE(n-r-c.If(present,bv(1),bv(0)),65535-key),p[0:0]==0,c.ULE(p,-1-2*n),c.Or(c.ULE(p+2*n,STACK-256),c.ULE(STACK+8,p))]
    endpoints=schema.get('endpoint_reads',{}).get(phase,{})
    first,last=symbol('first_word',16),symbol('last_word',16)
    if endpoints:
        f,t=wide(first),wide(last)
        # Each implication holds for every strictly increasing uint16 array with this rank.
        properties=c.And(c.ULE(f+n-1,t),c.Or(n!=1,first==last),
            c.If(r==0,c.If(present,f==key,c.UGT(f,key)),c.ULE(f+r,key)),
            c.If(r==n,c.ULT(t,key),c.If(c.And(present,r+1==n),t==key,c.UGE(t,key+n-1-r+c.If(present,bv(0),bv(1))))))
        domain.append(c.Or(n==0,properties))
    def window(b,l):return c.And(c.ULE(b,n),c.ULE(l,n-b),c.ULE(b,r),c.ULE(r,b+l),c.Or(~present,c.ULT(r,b+l)))
    def expr(src,st,env):
        def visit(node):
            if isinstance(node,ast.Constant) and type(node.value) is int:return bv(node.value)
            if isinstance(node,ast.Name):return env[node.id] if node.id in env else wide(getattr(st.regs,node.id))
            if isinstance(node,ast.UnaryOp) and isinstance(node.op,ast.USub):return -visit(node.operand)
            if isinstance(node,ast.BinOp):
                x,y=visit(node.left),visit(node.right)
                if isinstance(node.op,ast.Add):return x+y
                if isinstance(node.op,ast.Sub):return x-y
                if isinstance(node.op,ast.Mult):return x*y
                if isinstance(node.op,ast.RShift):return c.LShR(x,y)
                if isinstance(node.op,ast.BitAnd):return x&y
            raise ValueError('unsupported search invariant expression '+src)
        return visit(ast.parse(src,mode='eval').body)
    def reg(st,name):return getattr(st.regs,name)
    def post(st,section):
        b=expr(section['base'],st,refs);l=expr(section['length'],st,refs);env=dict(refs,B=b,L=l)
        constraints=[window(b,l),c.UGE(l,section.get('min',0)),c.ULE(l,section.get('max',65536))]
        if section.get('rank_inside'):constraints.append(c.ULT(r,b+l))
        if section.get('rank_positive'):constraints.append(c.UGT(r,0))
        if 'index' in section:
            env['I']=expr(section['index'],st,refs);index=env['I'];constraints.append(c.ULT(index,n))
            below,above=c.ULT(index,r),c.Or(c.UGT(index,r),c.And(index==r,~present))
            if section.get('index_below_rank'):constraints.append(below)
            if section.get('index_above_rank'):constraints.append(above)
            if section.get('index_needs_next'):constraints.append(c.ULT(index+1,n))
            if section.get('index_needs_previous'):constraints.append(c.UGT(index,0))
            if 'index_direction_flag' in section:
                flag=reg(st,section['index_direction_flag'])
                constraints.append(c.Or(c.And(flag==0,below),c.And(flag==1,above)))
        if 'minimum_cardinality' in section:constraints.append(c.UGE(n,section['minimum_cardinality']))
        for k,v in section['registers'].items():
            actual=reg(st,k);constraints.append(actual==expr(v,st,env)[len(actual)-1:0])
        return c.And(*constraints),l
    cuts=schema['cuts'];at=0 if phase=='entry' else cuts[phase]['offset'];st=project.factory.blank_state(addr=entry+at,add_options={angr.options.SYMBOL_FILL_UNCONSTRAINED_REGISTERS},remove_options=angr.options.resilience|{angr.options.UNICORN,angr.options.LAZY_SOLVES})
    saved={k:symbol('saved_'+k,64) for k in SAVED}
    for k,v in saved.items():setattr(st.regs,k,v)
    st.regs.rsp=STACK
    def bind(k,v):
        # Assign only the architectural argument width; unspecified high bits remain symbolic.
        name=project.arch.register_names[project.arch.registers[k][0]]
        count=project.arch.registers[k][1]*8
        if count==64:setattr(st.regs,k,v)
        else:setattr(st.regs,name,c.Concat(symbol('high_'+k,64-count),v[count-1:0]))
    if phase=='entry':
        for k,v in [('rdi',p),('esi',n),('dx',key)]:bind(k,v)
    else:
        section=cuts[phase]
        for k,v in section['registers'].items():bind(k,expr(v,st,refs))
        # Start from arbitrary registers satisfying the invariant, including its window coordinates.
        domain += [expr(section['base'],st,refs)==base,expr(section['length'],st,refs)==width,post(st,section)[0]]
    st.solver.add(*domain)
    if not st.solver.satisfiable():raise ValueError('empty cut invariant')
    st.memory.store(0x120000,c.BVV(0,128),endness='Iend_LE'); bad={};paths=[];wrong=[];visited=set();edges={}
    def obligation(s,label,condition):bad.setdefault(label,[]).append(c.And(*s.solver.constraints,condition))
    def on_read(s):
        nonlocal seq
        addr=s.inspect.mem_read_address;length=s.inspect.mem_read_length
        if not isinstance(length,int) or length not in (2,4,8,16):raise ValueError('unsupported load width')
        delta=addr-p;i=c.LShR(delta,1)
        obligation(s,'operand bounds',~c.And(delta[0:0]==0,c.ULE(length//2,n),c.ULE(i,n-length//2)))
        at_read=str(s.scratch.ins_addr-entry)
        if at_read in endpoints:
            if length!=2:raise ValueError('declared endpoint must be a uint16 word read')
            edge=endpoints[at_read];expected=bv(0) if edge=='first' else n-1
            obligation(s,edge+' endpoint address',i!=expected)
            s.globals['read_word']=first if edge=='first' else last;s.inspect.mem_read_address=bv(0x120000);return
        words=[]
        for j in range(length//2):
            v=symbol('load_'+str(seq),16);seq+=1;k=key[15:0];index=i+j
            if phase in schema.get('ordered_value_bounds',[]):
                # Strict ordering fixes value bounds even without knowing the other entries.
                # Clamp a fresh word to a superset of the possible values at this index.
                upper=65536-n+index; below_hi=key-r+index
                below_hi=c.If(c.ULT(below_hi,upper),below_hi,upper)
                above_lo=key+index-r+c.If(present,bv(0),bv(1));above_lo=c.If(c.UGT(above_lo,index),above_lo,index)
                def clamp(low,high):return c.If(c.ULT(wide(v),low),low[15:0],c.If(c.UGT(wide(v),high),high[15:0],v))
                below,above=clamp(index,below_hi),clamp(above_lo,upper)
            else:
                below,above=c.If(c.ULT(v,k),v,k-1),c.If(c.UGT(v,k),v,k+1)
            words.append(c.If(c.ULT(index,r),below,c.If(c.And(index==r,present),k,above)))
        s.globals['read_word']=words[0] if len(words)==1 else c.Concat(*reversed(words));s.inspect.mem_read_address=bv(0x120000)
    def after_read(s):s.inspect.mem_read_expr=s.globals['read_word']
    def on_write(s):raise ValueError('memory store requires a stack or array invariant')
    st.inspect.b('mem_read',when=angr.BP_BEFORE,action=on_read);st.inspect.b('mem_read',when=angr.BP_AFTER,action=after_read);st.inspect.b('mem_write',when=angr.BP_BEFORE,action=on_write)
    where={s['offset']:k for k,s in cuts.items()};pending=[(st,0)];steps=0
    while pending:
        cur,depth=pending.pop();off=cur.addr-entry
        if not 0<=off<size or depth>180 or steps>12000:raise ValueError('unaccounted path or cycle in cut fragment')
        steps+=1;visited.add(off)
        ret=project.loader.memory.load(cur.addr,1)==b'\xc3'
        if ret or (depth and off in where):
            dest='return' if ret else where[off];edges[dest]=edges.get(dest,0)+1;path=c.And(*cur.solver.constraints);paths.append(path)
            obligation(cur,'ABI at '+dest,~c.And(cur.regs.rsp==STACK,*(reg(cur,k)==v for k,v in saved.items())))
            if ret:
                ans=c.If(present,r[31:0],~r[31:0]);obligation(cur,'returned rank',cur.regs.eax!=ans);wrong.append(c.And(path,cur.regs.eax!=(ans^1)))
            else:
                invariant,newlen=post(cur,cuts[dest]);obligation(cur,'window at '+dest,~invariant)
                if phase!='entry':
                    forward=cuts[dest].get('rank_order',0)>cuts[phase].get('rank_order',0)
                    decrease=c.ULE(newlen,width) if forward else c.ULT(newlen,width)
                    # The finite outer stages order irreversible transitions, including tail-window widening.
                    source_stage=cuts[phase].get('termination_stage',0);target_stage=cuts[dest].get('termination_stage',0)
                    if source_stage!=target_stage:decrease=c.BoolV(target_stage>source_stage)
                    obligation(cur,'termination at '+dest,~decrease)
        else:
            ss=project.factory.successors(cur,num_inst=1)
            if ss.unconstrained_successors:raise ValueError('unconstrained branch')
            pending.extend((nextst,depth+1) for nextst in ss.flat_successors)
    if not paths:raise ValueError('no terminal path')
    bad['all paths accounted for']=[~c.Or(*paths)]
    def solve(label,expression,want):
        solver=z3.Solver();solver.set(timeout=25000);solver.add(*(c.backends.z3.convert(x) for x in domain),c.backends.z3.convert(expression));data=solver.to_smt2().encode();h=hashlib.sha256(data).hexdigest();f=goals/(h+'.smt2.gz')
        if not f.is_file():f.write_bytes(gzip.compress(data,mtime=0))
        a=str(solver.check());b=second_solver(data,60000)
        return {'phase':phase,'name':label,'expected':want,'sha256':h,'z3':a,'cvc5':b}
    def split_pointers(label,expression,guards=(),depth=0):
        if depth<4:
            for child in (expression,*expression.recursive_children_asts):
                if child.op=='If' and len(child)==64 and 'array_base' in child.variables and any('array_base' in v.variables for v in child.args[1:]):
                    cond,yes,no=child.args
                    for taken,v in ((True,yes),(False,no)):
                        piece=expression.replace(child,v).replace(cond,c.BoolV(taken))
                        yield from split_pointers(label+str(int(taken)),piece,(*guards,cond if taken else ~cond),depth+1)
                    return
        yield label,c.And(*guards,expression)
    answers=[]
    for label,xs in bad.items():
        split=schema.get('split_paths',{}).get(phase,[])
        pieces=list(enumerate(xs)) if label in split else [(None,c.Or(*xs))]
        for number,expr in pieces:
            title=label if number is None else label+' path '+str(number)
            parts=split_pointers(title+' ',expr) if label in schema.get('split_pointers',{}).get(phase,[]) else [(title,expr)]
            for part,condition in parts:answers.append(solve(part,condition,'unsat'))
    if wrong:answers.append(solve('deliberately wrong return',c.Or(*wrong),'sat'))
    return {'edges':edges,'visited_offsets':sorted(visited),'elapsed_s':time.monotonic()-begin,'obligations':answers}


def run(root,arm,schema):
    import angr
    logging.getLogger('angr').setLevel(logging.ERROR)
    exe=root/'artifacts'/(arm+'.elf');meta=native.load(root/'entrypoints.json')['croaring-search'][arm];digest=native.digest(exe)
    if meta['sha256']!=schema['text_sha256']:raise ValueError('search cut points belong to different linked text')
    project=angr.Project(str(exe),auto_load_libs=False);obj=project.loader.main_object;entry=obj.mapped_base+meta['address']-obj.linked_base
    if hashlib.sha256(project.loader.memory.load(entry,meta['bytes'])).hexdigest()!=meta['sha256']:raise ValueError('altered search routine')
    folder=root/'search-proof'/arm;folder.mkdir(parents=True,exist_ok=True);goals=folder/'goals';goals.mkdir(exist_ok=True)
    tools={**check_tools(),'cvc5':version('cvc5')};identity={'elf_sha256':digest,'schema':schema,'checker_sha256':CHECKER_SHA256,'crosscheck_sha256':CROSSCHECK_SHA256,'tools':tools};stamp=folder/'identity.json'
    if stamp.exists() and native.load(stamp)!=identity:raise ValueError('search proof resumption requires the same checker, inputs and solver versions')
    if not stamp.exists() and any(folder.glob('*.json')):raise ValueError('use a fresh folder for this proof revision')
    native.dump(stamp,identity);native.dump(folder/'schema.json',schema)
    started=time.monotonic();parts={};cuts=schema['cuts'];verdict=folder/'verdict.json';filled=[]
    for phase in ['entry',*cuts]:
        marker=folder/(phase+'.json')
        if marker.is_file():chunk=native.load(marker)
        else:
            try:chunk=phased(project,entry,meta['bytes'],schema,phase,goals)
            except (ValueError,TimeoutError,angr.errors.AngrError) as exc:chunk={'reason':str(exc),'obligations':[],'edges':{}}
            native.dump(marker,chunk)
        parts[phase]=chunk;filled.extend(chunk['obligations'])
    partitions=[];refinement_s=0.
    if schema.get('partition_open_queries'):
        from proofs.search_partitions import refine
        filled,partitions,refinement_s=refine(goals,filled)
        if schema.get('partition_open_rank_bands'):
            filled,extra,elapsed=refine(goals,filled,subdivide=True);partitions.extend(extra);refinement_s+=elapsed
    reachable={'entry'}
    for _ in range(len(cuts)+1):reachable.update(x for k in tuple(reachable-{'return'}) for x in parts[k]['edges'])
    passed=(reachable=={'entry','return',*cuts} and all(q['expected']==q['z3']==q['cvc5'] for q in filled) and any(q['expected']=='sat' for q in filled) and all(x['obligations'] for x in parts.values()))
    result={'elf_sha256':digest,'text_sha256':meta['sha256'],'checker_sha256':CHECKER_SHA256,'crosscheck_sha256':CROSSCHECK_SHA256,'status':'passed' if passed else 'inconclusive','tools':tools,'elapsed_s':sum(c.get('elapsed_s',0) for c in parts.values())+refinement_s,'obligations':filled,'refinements':partitions,'refinement_seconds':refinement_s,'phase_errors':{k:v['reason'] for k,v in parts.items() if 'reason' in v}}
    native.dump(verdict,result);return result
