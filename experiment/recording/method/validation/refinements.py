"""Apply a fixed sequence of full-domain refinements to unresolved induction queries."""
import gzip
import itertools
import time
from common import native, read, require, sha, target, digest
import z3
from proofs.crosscheck import solve
from split_proof import pieces, low_word
from proof import run_goal


def store(out, data):
    h = sha(data)
    (out/(h+'.smt2.gz')).write_bytes(gzip.compress(data, mtime=0))
    return h


def direct(raw, limit):
    solver=z3.Solver();solver.set(timeout=limit);solver.add(*z3.parse_smt2_string(raw.decode()))
    return {'z3':str(solver.check()), 'cvc5':solve(raw,limit)}


def solved(row):
    return row.get('z3') == row.get('cvc5') == 'unsat'


def refine_query(raw, out, phase, use_clamps=True):
    start=time.monotonic(); key=store(out,raw);record={'parent':key,'children':[],'phase':phase}
    # These guards partition any assignment. Apply them only to entry queries that mention both endpoint words.
    if phase=='entry' and use_clamps and all(n in raw for n in (b'cardinality',b'first_word',b'last_word',b'key')):
        n=z3.BitVec('cardinality',32);k,f,l=[z3.ZeroExt(16,z3.BitVec(x,16)) for x in ('key','first_word','last_word')]
        guards=(k-l+n-1>=0,z3.ULE(k-f,n-1));base=z3.And(*z3.parse_smt2_string(raw.decode()))
        for flags in itertools.product((False,True),repeat=2):
            s=z3.Solver();s.add(base,*(g if enabled else z3.Not(g) for g,enabled in zip(guards,flags)));payload=s.to_smt2().encode()
            child=refine_query(payload,out,'clamp',False);record['children'].append({'choices':flags,**child})
        record.update(method='endpoint partition',passed=all(c['passed'] for c in record['children']))
    else:
        parts=pieces(raw);record['method']='negated conjunction';record['passed']=bool(parts) and len(parts)<=32
        if record['passed']:
            for label,child in parts:
                h=store(out,child);row={'part':label,'parent':h};record['children'].append(row)
                # Run on the original BV leaf as well; unsupported translations supply no evidence.
                row['bitvectors']=direct(child,12000);done=solved(row['bitvectors'])
                if not done:
                    try:row['integers']=run_goal(child,out,h)
                    except ValueError as exc:row['integers']={'unsupported':str(exc)}
                    done=solved(row['integers'])
                if not done:
                    row['low_word']=low_word(child,out);done=bool(row['low_word'] and solved(row['low_word']))
                if not done:
                    from quotient_proof import bound_quotients
                    row['quotient']=bound_quotients(child,out);done=bool(row['quotient'] and row['quotient']['passed'])
                row['passed']=done;record['passed'] &= done
    record['seconds']=time.monotonic()-start
    return record


