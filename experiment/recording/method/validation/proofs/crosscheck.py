"""Replay the full-range search proof obligations using an independent SMT solver."""
import argparse
import gzip
import hashlib
from importlib.metadata import version
import json
from pathlib import Path
import time


def solve(data,timeout_ms=60000):
    import cvc5
    solver=cvc5.Solver(); solver.setOption('tlimit-per',str(timeout_ms))
    parser=cvc5.InputParser(solver)
    parser.setStringInput(cvc5.InputLanguage.SMT_LIB_2_6,'(set-logic QF_BV)\n'+data.decode(),'archive')
    answer=None
    while not parser.done():
        cmd=parser.nextCommand()
        if cmd.isNull(): break
        response=cmd.invoke(solver,parser.getSymbolManager()).strip()
        if cmd.getCommandName()=='check-sat':
            answer='unknown' if response.startswith('unknown (') else response
        elif response and response!='success': raise RuntimeError(response)
    if answer not in ('sat','unsat','unknown'): raise ValueError('missing solver result')
    return answer


def run(dest):
    evidence=json.loads((dest/'induction.json').read_text()); checks={}
    for arm in evidence['arms'].values():
        for phase in arm['phases'].values():
            for g in [*phase['goals'],*([phase['negative']] if phase['negative'] is not None else [])]:
                h=g['sha256']
                if h in checks: continue
                data=gzip.decompress((dest/'goals'/(h+'.smt2.gz')).read_bytes())
                if hashlib.sha256(data).hexdigest()!=h: raise ValueError('changed solver input')
                start=time.monotonic(); answer=solve(data)
                checks[h]={'answer':answer,'elapsed_s':round(time.monotonic()-start,4)}
    out={'solver':'cvc5','version':version('cvc5'),'checker_sha256':hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),'goals':checks}
    (dest/'crosscheck.json').write_text(json.dumps(out,indent=2,sort_keys=True)+'\n')
    print('cvc5', {r:sum(x['answer']==r for x in checks.values()) for r in ('sat','unsat','unknown')}, flush=True)

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__); p.add_argument('proof',type=Path);run(p.parse_args().proof)
