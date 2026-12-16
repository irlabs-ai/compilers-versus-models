"""Exact translation of a straight-line bit-vector formula to bounded integers.

Every intermediate has its SMT-LIB unsigned value. Wide add/multiply by a limb mask
use little-endian word identities to keep integer coefficients small. Unsupported
operators give no verdict. Returned SMT-LIB is replayed in both solvers.
"""
import math
import z3


def translate(assertions):
    constraints=[];memo={}; split={}; bounds={}
    def limited(x,bits):
        modulus=1<<bits
        return x % modulus
    def limbs(node):
        if node.get_id() in split:return split[node.get_id()]
        base=1<<64; args=node.children(); op=node.decl().kind()
        if op==z3.Z3_OP_BADD and node.size()==128:
            low,high=0,0
            for a in args:
                lo,hi=limbs(a);s=low+lo;c=z3.If(s>=base,1,0);low=s-base*c; high=high+hi+c
            result=(low,high%base)
        elif op==z3.Z3_OP_BMUL and node.size()==128 and len(args)==2 and any(z3.is_bv_value(a) and a.as_long()==base-1 for a in args):
            other=next(a for a in args if not (z3.is_bv_value(a) and a.as_long()==base-1));lo,hi=limbs(other)
            borrow=z3.If(lo==0,0,1);result=(base*borrow-lo,(lo-hi-borrow)%base)
        elif op==z3.Z3_OP_ZERO_EXT and args[0].size()<=64:result=(visit(args[0]),0)
        elif op==z3.Z3_OP_CONCAT and len(args)==2 and args[1].size()==64:result=(visit(args[1]),visit(args[0]))
        else:
            val=visit(node);result=(val%base,val/base)
        split[node.get_id()]=result;return result
    def visit(node):
        identity=node.get_id()
        if identity in memo:return memo[identity]
        op=node.decl().kind();args=node.children();width=node.size() if z3.is_bv(node) else None
        if z3.is_bv_value(node):v=z3.IntVal(node.as_long())
        elif op==z3.Z3_OP_UNINTERPRETED and not args:
            if width:
                v=z3.Int('uint_'+str(node));constraints.extend((v>=0,v<(1<<width)));bounds[str(v)]=(0,(1<<width)-1)
            else:v=z3.Bool(str(node))
        elif op==z3.Z3_OP_EXTRACT:
            hi,lo=node.params();source=args[0]
            if (hi,lo) in ((63,0),(127,64)) and source.size()==128:v=limbs(source)[lo//64]
            else:v=limited(visit(source)/(1<<lo),width)
        elif op==z3.Z3_OP_BMUL:
            multiplier=1;terms=[]
            for a in args:
                if z3.is_bv_value(a):multiplier*=a.as_long()
                else:terms.append(a)
            if len(terms)>1:raise ValueError('nonlinear multiplication')
            k=multiplier%(1<<width); k=k-(1<<width) if k>(1<<(width-1)) else k
            v=limited(k*(visit(terms[0]) if terms else 1),width)
        else:
            vs=[visit(a) for a in args]
            if op==z3.Z3_OP_BADD:v=limited(sum(vs),width)
            elif op==z3.Z3_OP_BSUB:v=limited(vs[0]-vs[1],width)
            elif op==z3.Z3_OP_BNEG:v=limited(-vs[0],width)
            elif op==z3.Z3_OP_CONCAT:
                v=vs[0]
                for a,b in zip(args[1:],vs[1:]):v=v*(1<<a.size())+b
            elif op in (z3.Z3_OP_BOR,z3.Z3_OP_BAND,z3.Z3_OP_BXOR):
                terms=[]
                for i in range(width):
                    bits=[(v/(1<<i))%2==1 for v in vs]
                    if op==z3.Z3_OP_BOR:bit=z3.Or(*bits)
                    elif op==z3.Z3_OP_BAND:bit=z3.And(*bits)
                    else:
                        bit=bits[0]
                        for b in bits[1:]:bit=z3.Xor(bit,b)
                    terms.append(z3.If(bit,1<<i,0))
                v=z3.Sum(terms)
            elif op==z3.Z3_OP_BNOT:v=(1<<width)-1-vs[0]
            elif op in (z3.Z3_OP_BSHL,z3.Z3_OP_BLSHR) and z3.is_bv_value(args[1]):
                shift=args[1].as_long();v=z3.IntVal(0) if shift>=width else limited(vs[0]*(1<<shift),width) if op==z3.Z3_OP_BSHL else vs[0]/(1<<shift)
            elif op==z3.Z3_OP_ZERO_EXT:v=vs[0]
            elif op==z3.Z3_OP_ITE:v=z3.If(*vs)
            elif op==z3.Z3_OP_EQ:v=vs[0]==vs[1]
            elif op==z3.Z3_OP_DISTINCT:v=z3.Distinct(*vs)
            elif op==z3.Z3_OP_NOT:v=z3.Not(vs[0])
            elif op==z3.Z3_OP_AND:v=z3.And(*vs)
            elif op==z3.Z3_OP_OR:v=z3.Or(*vs)
            elif op in (z3.Z3_OP_TRUE,z3.Z3_OP_FALSE):v=z3.BoolVal(op==z3.Z3_OP_TRUE)
            elif op in (z3.Z3_OP_ULEQ,z3.Z3_OP_ULT,z3.Z3_OP_UGEQ,z3.Z3_OP_UGT,z3.Z3_OP_SLEQ,z3.Z3_OP_SLT,z3.Z3_OP_SGEQ,z3.Z3_OP_SGT):
                x,y=vs
                if op in (z3.Z3_OP_SLEQ,z3.Z3_OP_SLT,z3.Z3_OP_SGEQ,z3.Z3_OP_SGT):
                    m=1<<args[0].size();x,y=[z3.If(a>=m//2,a-m,a) for a in (x,y)]
                if op in (z3.Z3_OP_ULEQ,z3.Z3_OP_SLEQ):v=x<=y
                elif op in (z3.Z3_OP_ULT,z3.Z3_OP_SLT):v=x<y
                elif op in (z3.Z3_OP_UGEQ,z3.Z3_OP_SGEQ):v=x>=y
                else:v=x>y
            else:raise ValueError('unsupported operator '+str(node.decl()))
        memo[identity]=v;return v
    rhs=[visit(x) for x in assertions];solver=z3.SolverFor('QF_LIA');solver.add(*constraints,*eliminate_small_quotients(rhs,bounds));return solver


def eliminate_small_quotients(assertions, bounds):
    """For bounded integer t, expand t div m and t mod m by its possible quotients."""
    known={}
    def walk(t):
        if t.get_id() in known:return known[t.get_id()]
        op=t.decl().kind();args=[walk(a) for a in t.children()];xs=[a[0] for a in args];rng=None
        if op==z3.Z3_OP_OR:expr=z3.Or(*xs)
        elif op==z3.Z3_OP_AND:expr=z3.And(*xs)
        elif op==z3.Z3_OP_ADD:expr=z3.Sum(xs)
        elif op==z3.Z3_OP_MUL:expr=math.prod(xs)
        elif op==z3.Z3_OP_DISTINCT:expr=z3.Distinct(*xs)
        else:expr=t.decl()(*xs) if xs else t
        if z3.is_int_value(t):rng=(t.as_long(),t.as_long())
        elif not xs and str(t) in bounds:rng=bounds[str(t)]
        elif op==z3.Z3_OP_ITE and args[1][1] and args[2][1]:rng=(min(args[1][1][0],args[2][1][0]),max(args[1][1][1],args[2][1][1]))
        elif args and all(a[1] for a in args):
            limits=[a[1] for a in args]
            if op==z3.Z3_OP_ADD:rng=(sum(lo for lo,hi in limits),sum(hi for lo,hi in limits))
            elif op==z3.Z3_OP_SUB and len(limits)==2:rng=(limits[0][0]-limits[1][1],limits[0][1]-limits[1][0])
            elif op==z3.Z3_OP_UMINUS:rng=(-limits[0][1],-limits[0][0])
            elif op==z3.Z3_OP_MUL:
                lo=hi=1
                for l,h in limits:
                    vals=(lo*l,lo*h,hi*l,hi*h);lo,hi=min(vals),max(vals)
                rng=(lo,hi)
            elif op in (z3.Z3_OP_MOD,z3.Z3_OP_IDIV) and limits[1][0]==limits[1][1] and limits[1][0]>0:
                m=limits[1][0];lo,hi=limits[0];first,last=lo//m,hi//m
                if last-first<=8:
                    q=z3.IntVal(first)
                    for k in range(first+1,last+1):q=z3.If(xs[0]>=k*m,k,q)
                    expr=q if op==z3.Z3_OP_IDIV else xs[0]-q*m
                rng=(first,last) if op==z3.Z3_OP_IDIV else (lo-first*m,hi-first*m) if first==last else (0,m-1)
        known[t.get_id()]=(expr,rng);return expr,rng
    return [z3.simplify(walk(x)[0]) for x in assertions]
