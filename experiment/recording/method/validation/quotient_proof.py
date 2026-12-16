"""Overapproximate unsigned (a*b mod 2**w) / d by its proved order bounds."""
import gzip
import z3
import cvc5
from common import sha


def save(goals,body):
    h=sha(body);(goals/(h+'.smt2.gz')).write_bytes(gzip.compress(body,mtime=0));return h


def arithmetic_lemma(width,goals):
    # Euclidean division supplies q*d+r=a*b-k*2^w with r,k nonnegative.
    # If q>a and d>=b, the following difference is strictly positive.
    a,b,d,q,r,k=z3.Ints('a b d q r k');m=2**width
    difference=q*d+r-a*b+k*m; positive=(q-a)*d+a*(d-b)+r+k*m
    queries=[('identity',difference!=positive,'unsat'),('order',z3.And(q>a,d>0,d>=b,a>=0,r>=0,k>=0,positive==0),'unsat'),('equality control',z3.And(a==1,b==1,d==1,q==a,r==0,k==0,difference==0),'sat')]
    evidence={}
    for label,test,want in queries:
        s=z3.SolverFor('QF_NIA');s.set(timeout=12000);s.add(test);body=s.to_smt2().encode();h=save(goals,body)
        other=cvc5.Solver();other.setOption('tlimit-per','12000');p=cvc5.InputParser(other);p.setStringInput(cvc5.InputLanguage.SMT_LIB_2_6,'(set-logic QF_NIA)\n'+body.decode(),'order');ans=None
        while not p.done():
            cmd=p.nextCommand()
            if cmd.isNull():break
            text=cmd.invoke(other,p.getSymbolManager()).strip()
            if cmd.getCommandName()=='check-sat':ans=text.split()[0]
            elif text and text!='success':raise ValueError(text)
        evidence[label]={'goal':h,'expected':want,'z3':str(s.check()),'cvc5':ans}
    return evidence


def trim_zero(x):
    while x.decl().kind()==z3.Z3_OP_ZERO_EXT or (z3.is_app_of(x,z3.Z3_OP_CONCAT) and x.num_args()==2 and z3.is_bv_value(x.arg(0)) and x.arg(0).as_long()==0):x=x.arg(x.num_args()-1)
    return x


def bound_quotients(raw,goals):
    from refinements import direct,solved
    from proof import run_goal
    terms=list(z3.parse_smt2_string(raw.decode()));stack=list(terms);seen=set();replace=[];bounds=[];lemmas={}
    while stack:
        t=stack.pop()
        if t.get_id() in seen:continue
        seen.add(t.get_id());stack.extend(t.children())
        if not z3.is_app_of(t,z3.Z3_OP_BUDIV):continue
        numerator=trim_zero(t.arg(0));denominator=t.arg(1)
        if not z3.is_app_of(numerator,z3.Z3_OP_BMUL) or numerator.num_args()!=2:continue
        if len(replace)>=4:return None
        w=numerator.size();W=t.size();q=z3.FreshConst(t.sort(),prefix='quotient_bound');replace.append((t,q));a,b=[z3.ZeroExt(W-w,c) if W>w else c for c in numerator.children()]
        for upper,factor in ((a,b),(b,a)):
            bounds.append(z3.Implies(z3.And(denominator!=0,z3.ULE(factor,denominator)),z3.ULE(q,upper)))
        if w not in lemmas:lemmas[w]=arithmetic_lemma(w,goals)
    if not replace:return None
    ok=all(r['expected']==r['z3']==r['cvc5'] for qs in lemmas.values() for r in qs.values());s=z3.Solver();s.add(*(z3.substitute(t,*replace) for t in terms),*bounds);body=s.to_smt2().encode();h=save(goals,body)
    direct_result=direct(body,12000);integer={}
    if not solved(direct_result):
        try:integer=run_goal(body,goals,h)
        except ValueError as exc:integer={'unsupported':str(exc)}
    return {'lemmas':lemmas,'substitutions':[(x.sexpr(),str(y)) for x,y in replace],'abstract':h,'bitvectors':direct_result,'integers':integer,'passed':ok and (solved(direct_result) or solved(integer))}
