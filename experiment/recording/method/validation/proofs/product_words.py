"""Check residual addmul carry obligations for arbitrary low and high product words."""
import gzip
import hashlib
from importlib.metadata import version
from pathlib import Path
import time


def abstract_products(formula):
    """Every concrete multiplication is one assignment to an unconstrained 128-bit word."""
    import z3

    def normalize(value):
        while value.decl().kind() == z3.Z3_OP_ZERO_EXT:
            value = value.arg(0)
        while value.decl().kind() == z3.Z3_OP_CONCAT and value.num_args() == 2:
            high, low = value.children()
            if not z3.is_bv_value(high) or high.as_long():
                break
            value = low
        return value

    seen, products, replacements, bounds = set(), {}, [], {}
    pending = [formula]
    while pending:
        node = pending.pop()
        if node.get_id() in seen:
            continue
        seen.add(node.get_id())
        if node.decl().kind() != z3.Z3_OP_BMUL or node.num_args() != 2:
            pending.extend(node.children())
            continue
        terms = [normalize(v) for v in node.children()]
        operands = tuple(sorted(('integer',str(v.as_long())) if z3.is_bv_value(v) else ('term',v.sexpr()) for v in terms))
        if operands not in products:
            products[operands] = z3.BitVec('independent_product_words_'+str(len(products)),128)
        # Two unsigned limbs never produce a high half of UINT64_MAX. This
        # retains every concrete product, including the maximum (2**64-1)**2.
        narrow = all(v.as_long() < 2**64 if z3.is_bv_value(v) else v.size() <= 64 for v in terms)
        bounds[operands] = bounds.get(operands, True) and narrow
        if node.size()>128:
            raise ValueError('unexpected product width')
        replacements.append((node,z3.Extract(node.size()-1,0,products[operands])))
        # Each application denotes an upper bound, independent of the actual solution algorithm.
    limits=[z3.ULE(products[operands], (2**64-1)**2) for operands,narrow in bounds.items() if narrow]
    return z3.And(z3.substitute(formula,*replacements), *limits),len(products)


def run(root):
    import z3
    from proofs.crosscheck import solve
    import native
    bounded=native.load(root/'mini-gmp-addmul/symbolic/symbolic.json')['arms']
    initial=native.load(root/'product-proof/products.json')['arms']
    folder=root/'product-words-bounded';goals=folder/'goals';goals.mkdir(parents=True,exist_ok=True)
    report={'checker_sha256':native.digest(Path(__file__)), 'tools':{'z3-solver':version('z3-solver'),'cvc5':version('cvc5')},'arms':{}}
    for arm, earlier in initial.items():
        cases={tuple(x['shape']):x for x in bounded[arm]['cases']};rows=[]
        for row in earlier:
            if row['z3']==row['cvc5']=='unsat':continue
            source=cases[tuple(row['shape'])]['concrete_sha256']
            raw=gzip.decompress((root/'mini-gmp-addmul/symbolic/goals'/(source+'.smt2.gz')).read_bytes())
            if hashlib.sha256(raw).hexdigest()!=source or source!=row['original']:raise ValueError('wrong concrete addmul obligation')
            start=time.monotonic();query,count=abstract_products(z3.And(*z3.parse_smt2_string(raw.decode())))
            solver=z3.Solver();solver.set(timeout=6000);solver.add(query);data=solver.to_smt2().encode();digest=hashlib.sha256(data).hexdigest()
            (goals/(digest+'.smt2.gz')).write_bytes(gzip.compress(data,mtime=0))
            rows.append({'shape':row['shape'],'original':source,'generalized':digest,'products':count,'z3':str(solver.check()),'cvc5':solve(data,6000),'elapsed_s':time.monotonic()-start})
        report['arms'][arm]=rows
        print(arm,[(q['z3'],q['cvc5']) for q in rows],flush=True)
    native.dump(folder/'verdicts.json',report)
    return report
