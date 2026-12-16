"""Split a full-width addmul claim on the carry conditions present in its counterexample formula."""
import gzip
import hashlib
from pathlib import Path
import time


def run(root):
    import z3
    import native
    from proofs.crosscheck import solve
    origin=root/'product-words-bounded'; source=native.load(origin/'verdicts.json')['arms']
    area=root/'product-cases'; goals=area/'goals';goals.mkdir(exist_ok=True,parents=True)
    report={'checker_sha256':native.digest(Path(__file__)),'arms':{}}
    for arm,rows in source.items():
        answers=[]
        for prior in rows:
            sha=prior['generalized'];data=gzip.decompress((origin/'goals'/(sha+'.smt2.gz')).read_bytes())
            if hashlib.sha256(data).hexdigest()!=sha:raise ValueError('changed parent formula')
            started=time.monotonic();parent=z3.And(*z3.parse_smt2_string(data.decode()));seen=set();pending=[parent];guards={}
            while pending:
                term=pending.pop()
                if term.get_id() in seen:continue
                seen.add(term.get_id());pending.extend(term.children())
                if term.decl().kind()==z3.Z3_OP_ITE:
                    guard=term.arg(0);guards[guard.sexpr()]=guard
            order=sorted(guards,key=lambda a:(len(a),a))[:4]
            def branch(path, label):
                # A leaf is only counted when both solvers close the exact same asserted formula.
                # Each split uses g / not(g), so the two children cover the parent without assumptions.
                query=z3.And(parent,*path);solver=z3.Solver();solver.set(timeout=6000);solver.add(query)
                raw=solver.to_smt2().encode();h=hashlib.sha256(raw).hexdigest();(goals/(h+'.smt2.gz')).write_bytes(gzip.compress(raw,mtime=0))
                a=str(solver.check());b=solve(raw,6000);node={'path':label,'sha256':h,'z3':a,'cvc5':b}
                if a==b=='unsat' or len(path)==len(order) or 'sat' in (a,b):return node
                term=guards[order[len(path)]]
                node['split']=term.sexpr();node['branches']=[branch([*path,z3.Not(term)],label+'0'),branch([*path,term],label+'1')]
                return node
            tree=branch([], '');leaves=[];todo=[tree]
            while todo:
                item=todo.pop()
                if 'branches' in item:todo.extend(item['branches'])
                else:leaves.append(item)
            status='passed' if all(x['z3']==x['cvc5']=='unsat' for x in leaves) else 'inconclusive'
            answers.append({'shape':prior['shape'],'source':sha,'tree':tree,'status':status,'elapsed_s':time.monotonic()-started})
            print(arm,prior['shape'],status,len(leaves),flush=True)
        report['arms'][arm]=answers;native.dump(area/'verdicts.json',report)
    return report
