"""Recheck inconclusive mini-GMP arithmetic obligations with width-consistent products."""
import argparse
import gzip
import hashlib
from importlib.metadata import version
import json
from pathlib import Path
import time


def generalize(formula):
    import z3
    products = {}
    replacements = []
    seen = set()

    def unsigned_term(term):
        # Only drop bits that are identically zero. The remaining unsigned integer is identical.
        while True:
            if term.decl().kind() == z3.Z3_OP_ZERO_EXT:
                term = term.arg(0)
            elif (term.decl().kind() == z3.Z3_OP_CONCAT and term.num_args() == 2
                  and z3.is_bv_value(term.arg(0)) and term.arg(0).as_long() == 0):
                term = term.arg(1)
            else:
                return term

    pending = [formula]
    while pending:
        term = pending.pop()
        if term.get_id() in seen: continue
        seen.add(term.get_id())
        if term.decl().kind() != z3.Z3_OP_BMUL or term.num_args() != 2:
            pending.extend(term.children()); continue
        left, right = term.children()
        if z3.is_bv_value(left): left,right = right,left
        if z3.is_bv_value(right):
            value = right.as_long()
            if value and value & (value + 1) == 0:
                replacements.append((term, (left << value.bit_length()) - left))
            continue
        # A low-half multiply and a double-width multiply of the same two unsigned
        # values are projections of one mathematical product. Freeing that product
        # enlarges the input domain. Only UNSAT can establish a claim via this rule.
        key = tuple(sorted(t.sexpr() for t in map(unsigned_term, (left,right))))
        if key not in products: products[key] = z3.BitVec(f'arbitrary_product_{len(products)}',128)
        if term.size() > 128: raise ValueError('unexpected product width')
        replacements.append((term, z3.Extract(term.size()-1,0,products[key])))
    return z3.substitute(formula,*replacements), len(products)


def run(root):
    import z3
    from crosscheck import solve
    dest=root/'product-proof'; dest.mkdir(exist_ok=True); goals=dest/'goals'; goals.mkdir(exist_ok=True)
    source=root/'mini-gmp-addmul'/'symbolic'; original=json.loads((source/'symbolic.json').read_bytes())
    record={'checker_sha256':hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
            'replay_sha256':hashlib.sha256(Path(__file__).with_name('crosscheck.py').read_bytes()).hexdigest(),
            'tools':{'z3-solver':version('z3-solver'),'cvc5':version('cvc5')},'arms':{}}
    for arm, proof in original['arms'].items():
        out=[]; record['arms'][arm]=out
        for row in proof['cases']:
            if row['answer']!='unknown' or 'concrete_sha256' not in row: continue
            h=row['concrete_sha256']; data=gzip.decompress((source/'goals'/(h+'.smt2.gz')).read_bytes())
            if hashlib.sha256(data).hexdigest()!=h: raise ValueError('incorrect original solver input')
            query,count=generalize(z3.And(*z3.parse_smt2_string(data.decode())))
            solver=z3.Solver(); solver.set(timeout=6000); solver.add(query)
            target=solver.to_smt2().encode(); digest=hashlib.sha256(target).hexdigest()
            (goals/(digest+'.smt2.gz')).write_bytes(gzip.compress(target,mtime=0))
            start=time.monotonic(); answer=str(solver.check()); other=solve(target,6000)
            out.append({'shape':row['shape'],'original':h,'generalized':digest,'products':count,
                        'z3':answer,'cvc5':other,'elapsed_s':round(time.monotonic()-start,3)})
        print(arm, [(r['shape'],r['z3'],r['cvc5']) for r in out],flush=True)
        (dest/'products.json').write_text(json.dumps(record,sort_keys=True,indent=2)+'\n')

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__); parser.add_argument('run',type=Path)
    run(parser.parse_args().run)
