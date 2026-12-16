"""Split a timed-out induction query into disjoint, exhaustive rank and presence cases."""
import gzip
import hashlib
import time
from pathlib import Path
from proofs.crosscheck import solve as crosscheck


def refine(folder,rows,subdivide=False):
    import z3
    result=[];parents=[];started=time.monotonic()
    for row in rows:
        if row['expected']!='unsat' or 'unknown' not in (row['z3'],row['cvc5']):
            result.append(row);continue
        h=row['sha256'];data=gzip.decompress((folder/(h+'.smt2.gz')).read_bytes())
        if hashlib.sha256(data).hexdigest()!=h:raise ValueError('changed search query')
        original=z3.And(*z3.parse_smt2_string(data.decode()));n=z3.BitVec('cardinality',32);r=z3.BitVec('insertion_index',32);hit=z3.Bool('present');children=[]
        if subdivide:
            title='insertion index in 16384-wide unsigned bands'
            bounds=[(f'rank {k}..{k+16383}',z3.And(z3.UGE(r,k),z3.ULT(r,k+16384))) for k in range(0,65536,16384)]
            bounds.append(('rank 65536 or higher',z3.UGE(r,65536)))
        else:
            title='first/end/interior × absent/present'
            classes=[('first',r==0),('end',z3.And(r!=0,r==n)),('interior',z3.And(r!=0,r!=n))]
            bounds=[(f'{bound}, hit={int(present)}',z3.And(where,hit==present)) for bound,where in classes for present in (False,True)]
        for suffix,condition in bounds:
            name=f"{row['name']} / {suffix}"
            equation=z3.simplify(z3.And(original,condition),som=True,pull_cheap_ite=True,local_ctx=True)
            solver=z3.Then('simplify','propagate-values','solve-eqs','reduce-bv-size','simplify','bit-blast','sat').solver()
            solver.set(timeout=25000);solver.add(equation);smt=solver.to_smt2().encode()
            # Z3 can print private totalized division operators after simplifying a
            # known-nonzero divisor. Keep the original, portable parent AND guard in that case.
            if any(op in smt for op in (b'bvudiv_i', b'bvurem_i', b'bvsdiv_i', b'bvsrem_i', b'bvsmod_i')):
                solver=z3.Solver();solver.set(timeout=25000);solver.add(original,condition);smt=solver.to_smt2().encode()
            sha=hashlib.sha256(smt).hexdigest();dest=folder/(sha+'.smt2.gz')
            if not dest.is_file():dest.write_bytes(gzip.compress(smt,mtime=0))
            one=str(solver.check());two=crosscheck(smt,60000)
            result.append({'phase':row['phase'],'name':name,'parent_sha256':h,'sha256':sha,'z3':one,'cvc5':two,'expected':'unsat'});children.append(sha)
        parents.append({'original':row,'partition':title,'children':children})
    return result,parents,time.monotonic()-started
