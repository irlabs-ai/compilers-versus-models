"""Binary-specific dominance certificates. No inference is made from uncovered code alone."""
import struct
from common import REG, digest, read, require, sha, symbol_bytes, target


def predecessors(rows):
    """Decode the destinations of every x86 direct branch from its signed displacement."""
    starts={o for o,_,_ in rows}; incoming={o:set() for o in starts}
    for off,b,text in rows:
        op=text.split()[0];end=off+len(b);edges=[]
        if op.startswith('j'):
            if b[0] in (0xeb,0xe9) or 0x70<=b[0]<=0x7f:displacement=b[1:]
            elif b[0]==0x0f and 0x80<=b[1]<=0x8f:displacement=b[2:]
            else:raise ValueError('non-direct branch')
            edges.append(end+int.from_bytes(displacement,'little',signed=True))
        if op not in ('jmp','ret','ud2'):edges.append(end)
        if op=='call':
            require(b[0]==0xe8,'indirect call');callee=end+int.from_bytes(b[1:],'little',signed=True)
            if callee in starts:edges.append(callee)
        for e in edges:
            require(e in starts,'unmodeled transfer');incoming[e].add(off)
    return incoming


def certify(run,work,arm):
    if work not in ('bzip2','csparse-dfs'):return []
    exe,full,obj=target(run,arm);sym=read(REG/'workloads'/work/'spec.json')['symbol'];_,text=symbol_bytes(full,sym,exe)
    certificates={'098669e8793e3b772b73ec8f2afb3923c7c535433ff08978a732012a0e32a95f':'mtf-count',
                  '482b399e553feaff054fb02012d023fa24562d29df5220348c53c41ae9f0b89e':'mtf-ladder',
                  '5f130a9d41ea3a69034d48ec05d217d87f6f98067e63ac0437440f0d6c07926e':'dfs-cursor'}
    certificate=certificates.get(digest(exe))
    if not certificate:return []
    raw=read(run/'traces/summary.json')['arms'][arm]['linked_instructions'];rows=[(o,bytes.fromhex(b),s) for o,b,s in raw];require(b''.join(b for _,b,_ in rows)==text and all(text[o:o+len(b)]==b for o,b,_ in rows),'certificate text');pred=predecessors(rows);ops={o:b.hex() for o,b,_ in rows}
    if certificate=='mtf-ladder':
        from mtf_certificate import verify
        return verify(rows,pred)
    if work=='csparse-dfs':
        expected={238:'4d8b10',241:'4d85d2',244:'0f880c030000',1030:'55',1031:'eb04'}
        require(all(ops[k]==v for k,v in expected.items()) and pred[241]=={238} and pred[244]=={241} and pred[1030]=={244} and pred[1031]=={1030},'negative cursor edge')
        # +238 is the marked identity root at entry. r8 is the unmodified pstack pointer.
        # For every defined traversal of such a root, its next read index must be >=0:
        # p2=UNFLIP(Gp[j+1]) >= 0; a negative cursor satisfies cursor<p2 and indexes Gi before 0.
        return [1030,1031]
    expected={20:'e8b1ffffff',50:'418b4c247c',103:'83f901',106:'0f849b030000',112:'41837c246c01',118:'0f8496030000'}
    require(all(ops[k]==v for k,v in expected.items()),'alphabet-size branches')
    region={o for o in ops if 1042<=o<1083};require({(p,o) for o in region for p in pred[o] if p not in region}=={(118,1042)} and pred[118]=={112} and pred[112]=={106} and pred[106]=={103},'single entry to one-position block')
    # The fixed, source-pinned driver's inUse is the characteristic function of the block.
    # Its immutable makeMaps_e returns this cardinality in nInUse. For nblock=1 it is 1.
    return sorted(region)
