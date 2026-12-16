"""Distribute a violated conjunctive postcondition over its failed clauses."""
import gzip
import json
import tarfile
import time
from common import ROOT, REG, native, read, require, sha
from proof import run_goal
import z3


def pieces(raw):
    terms=list(z3.parse_smt2_string(raw.decode()));flat=[]
    while terms:
        t=terms.pop()
        if z3.is_and(t):terms.extend(t.children())
        else:flat.append(t)
    choices=[x for x in flat if z3.is_not(x) and z3.is_and(x.arg(0))]
    if not choices:return [('',raw)]
    clause=max(choices,key=lambda x:x.arg(0).num_args());base=[x for x in flat if not x.eq(clause)];out=[]
    for i,part in enumerate(clause.arg(0).children()):
        s=z3.Solver();s.add(*base,z3.Not(part));out.append((str(i),s.to_smt2().encode()))
    return out


def low_word(raw,goals):
    """Identify a narrow postcondition value equal to the low bits of a wider term.
    Each substitution needs an unconditional two-solver lemma on the original BV terms.
    """
    from proofs.crosscheck import solve
    assertions=list(z3.parse_smt2_string(raw.decode()));tail=assertions[-1]
    if not (z3.is_not(tail) and tail.arg(0).num_args()==2):return None
    narrow=tail.arg(0).arg(0)
    if not z3.is_bv(narrow) or not 2<=narrow.size()<=16:return None
    memo={};todo=list(assertions);nodes=[]
    while todo:
        t=todo.pop()
        if t.get_id() in memo:continue
        memo[t.get_id()]=t;todo.extend(t.children());nodes.append(t)
    def variables(t):
        from z3.z3util import get_vars
        return {str(x) for x in get_vars(t)}
    names=variables(narrow);targets=[x for x in nodes if z3.is_bv(x) and x.size()>narrow.size() and variables(x)==names]
    for w in sorted(targets,key=lambda x:(x.size(),len(x.sexpr()),x.sexpr()))[:32]:
        low=z3.Extract(narrow.size()-1,0,w);s=z3.Solver();s.set(timeout=700);s.add(low!=narrow)
        if str(s.check())!='unsat':continue
        lemma=s.to_smt2().encode()
        if solve(lemma,700)!='unsat':continue
        key=sha(lemma);(goals/(key+'.smt2.gz')).write_bytes(gzip.compress(lemma,mtime=0))
        revised=z3.Solver();revised.add(*(z3.substitute(a,(narrow,low)) for a in assertions));body=revised.to_smt2().encode();h=sha(body);(goals/(h+'.smt2.gz')).write_bytes(gzip.compress(body,mtime=0));a=z3.Solver();a.set(timeout=12000);a.add(*z3.parse_smt2_string(body.decode()));
        answer={'lemma':key,'lemma_z3':'unsat','lemma_cvc5':'unsat','old':narrow.sexpr(),'new':low.sexpr(),'rewritten':h,'z3':str(a.check()),'cvc5':solve(body,12000)}
        if answer['z3']==answer['cvc5']=='unsat':return answer
    return None
