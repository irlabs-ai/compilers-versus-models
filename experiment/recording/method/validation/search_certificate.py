"""Inspect an unfamiliar binarySearch loop or check a bound full-range induction certificate."""
import argparse
import os
import re
import shutil
from pathlib import Path
from common import ROOT, digest, native, read, require, sha, symbol_bytes
from trace_edits import instructions


def inspect(elf, full):
    addr,code=symbol_bytes(full,'binarySearch',elf);_,rows=instructions(full,'binarySearch');edges=[];indexes=set()
    for off,raw,ins in rows:
        match=re.match(r'j\w+\s+([0-9a-f]+)\s',ins)
        if match and int(match[1],16)-addr<=off:edges.append([off,int(match[1],16)-addr])
        indexes.update(re.findall(r'\[rdi\+(r\w+)\*2',ins))
    return {'elf_sha256':digest(elf),'address':addr,'bytes':len(code),'text_sha256':sha(code),'back_edges':edges,'index_registers':sorted(indexes),'instructions':rows}


def candidate_schema(inv):
    # A hint, checked over arbitrary machine states. Infer one increasing array index
    # and its [index,N) window when there is a unique loop head and indexed operand.
    headers={e[1] for e in inv['back_edges']};indices=inv['index_registers']
    if len(headers)!=1 or len(indices)!=1:return None
    i=indices[0]
    if i in ('rdi','rsi','rdx','rsp','rbp','rbx','r12','r13','r14','r15'):return None
    return {'text_sha256':inv['text_sha256'],'cuts':{'scan':{'offset':headers.pop(),'base':i,'length':'N - '+i,'registers':{'rdi':'P','esi':'N','dx':'K',i:'B'}}}}


def certify(elf,full,out,hint=None,known=True):
    inv=inspect(elf,full);out.mkdir(parents=True,exist_ok=False); report={k:v for k,v in inv.items() if k!='instructions'}
    report.update(status='inconclusive',human_certificate=hint is not None)
    file=ROOT/'proofs/search-schemas'/(inv['text_sha256']+'.json')
    if hint:
        schema=read(hint);source='submitted invariant';require(schema['text_sha256']==inv['text_sha256'],'certificate belongs to another body')
    elif known and file.exists():schema=read(file);source='archived byte-bound invariant'
    else:schema=candidate_schema(inv);source='inferred scan invariant' if schema else 'unrecognized loop'
    report['source']=source
    native.dump(out/'inspection.json',dict(report,listing=[[o,b.hex(),s] for o,b,s in inv['instructions']]))
    if schema:
        heads={o for o,_,_ in inv['instructions']};require(len({v['offset'] for v in schema['cuts'].values()})==len(schema['cuts']) and all(v['offset'] in heads and v['offset']>0 for v in schema['cuts'].values()),'invalid cut instruction')
        (out/'artifacts').mkdir();shutil.copyfile(elf,out/'artifacts/input.elf');native.dump(out/'entrypoints.json',{'croaring-search':{'input':{'address':inv['address'],'bytes':inv['bytes'],'sha256':inv['text_sha256']}}});native.dump(out/'candidate-schema.json',schema)
        from proofs.search_ranges import run
        v=run(out,'input',schema);report.update(status=v['status'],phase_errors=v['phase_errors'],open_queries=sum(q['expected']!=q['z3'] or q['expected']!=q['cvc5'] for q in v['obligations']))
    native.dump(out/'result.json',report);return report

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('elf',type=Path);p.add_argument('symbols',type=Path);p.add_argument('output',type=Path);p.add_argument('--schema',type=Path);p.add_argument('--inspect',action='store_true');a=p.parse_args()
    if a.inspect:
        v=inspect(a.elf,a.symbols);v.pop('instructions');native.dump(a.output,dict(v,suggested=candidate_schema(v)))
    else:print(certify(a.elf,a.symbols,a.output,a.schema))
