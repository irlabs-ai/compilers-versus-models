"""Refine concrete registered obligations without weakening any input domain."""
import argparse
import gzip
import itertools
import tarfile
import time
from pathlib import Path
from common import digest, native, read, require, sha, target
from linear_proof import translate
import z3
import cvc5


def run_goal(raw, out, parent, expected='unsat'):
    require(sha(raw)==parent,'changed source obligation'); start=time.monotonic()
    solver=translate(z3.parse_smt2_string(raw.decode()));solver.set(timeout=12000)
    body=solver.to_smt2().encode();key=sha(body);(out/(key+'.smt2.gz')).write_bytes(gzip.compress(body,mtime=0))
    other=cvc5.Solver();other.setOption('tlimit-per','12000');p=cvc5.InputParser(other);p.setStringInput(cvc5.InputLanguage.SMT_LIB_2_6,'(set-logic QF_LIA)\n'+body.decode(),'replay');result=None
    while not p.done():
        cmd=p.nextCommand()
        if cmd.isNull():break
        ans=cmd.invoke(other,p.getSymbolManager()).strip()
        if cmd.getCommandName()=='check-sat':result=ans.split()[0]
        elif ans and ans!='success':raise ValueError(ans)
    return {'parent':parent,'lia':key,'z3':str(solver.check()),'cvc5':result,'expected':expected,'seconds':time.monotonic()-start}


