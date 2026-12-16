"""Generate ordered adjacency and an independent graph finishing-order oracle."""
import argparse
import hashlib
import json
from pathlib import Path
import random
import struct

MIXES = ('path', 'branching', 'irregular')


def record(n, family, rng, *, permutation=False, missing=False, subset=False, repetitions=1):
    nodes = list(range(n))
    rng.shuffle(nodes)
    adj = [[] for _ in nodes]
    for i, v in enumerate(nodes):
        if family == 'path' and i + 1 < n:
            adj[v].append(nodes[i + 1])
        elif family == 'branching':
            # Vary both child order and branching, preserving reachability from nodes[0].
            if i:
                adj[nodes[rng.randrange(max(0, (i-1)//3 - 1), (i-1)//3 + 1)]].append(v)
        elif family == 'irregular':
            adj[v].extend(rng.choices(nodes, k=rng.randrange(2, 10)))
    vertices = list(range(n))
    if permutation:
        rng.shuffle(vertices)
        if missing:
            for j in range(2, n, 7): vertices[j] = -1
    roots = [nodes[0], *nodes[1:]] if not subset else nodes[::5]
    offsets = [0]
    for row in adj: offsets.append(offsets[-1]+len(row))
    edges = [v for row in adj for v in row]
    # Output specification: reverse the finishing sequence of ordered DFS over the root forest.
    seen = set(); finished = []
    for root in roots:
        if root in seen: continue
        seen.add(root)
        stack = [(root, iter(adj[vertices[root]] if vertices[root]>=0 else []))]
        while stack:
            node, children = stack[-1]
            child = next(children, None)
            if child is None:
                finished.append(node); stack.pop()
            elif child not in seen:
                seen.add(child); stack.append((child, iter(adj[vertices[child]] if vertices[child]>=0 else [])))
    graph = struct.pack('<5I', n, len(edges), len(roots), int(permutation), repetitions)
    def pack(code, values): return struct.pack(f'<{len(values)}{code}', *values)
    graph += pack('I', offsets)+pack('I', edges)+pack('I', roots)
    if permutation: graph += pack('i', vertices)
    marks = [-value-2 if j in seen else value for j, value in enumerate(offsets)]
    answer = struct.pack('<qQ', n-len(seen), repetitions*len(seen))+pack('q', list(reversed(finished)))+pack('q', marks)
    return graph, answer


def generate(root):
    root.mkdir(parents=True, exist_ok=True); manifest={}
    def save(name, cases):
        records=list(cases); data=b''.join(x for x,_ in records); gold=b''.join(y for _,y in records)
        (root/(name+'.in')).write_bytes(data); (root/(name+'.out')).write_bytes(gold)
        manifest[name]={'records':len(records),'input_bytes':len(data),'output_bytes':len(gold),'input_sha256':hashlib.sha256(data).hexdigest(),'output_sha256':hashlib.sha256(gold).hexdigest()}
    for phase,seed,sizes in [('ordinary',0xD510,(1,2,6,19,64)),('audit',0xD520,tuple(range(1,103))),('memory',0xD530,(1,8,61,127)),('witness',0xD540,(12,41,117))]:
        rng=random.Random(seed)
        save(phase,(record(n,m,rng,permutation=i%3!=0,missing=i%4==0,subset=i%3==1) for i,n in enumerate(sizes) for m in MIXES))
    for phase,seed in [('screen',0xD551),('holdout',0xD561)]:
        for i,m in enumerate(MIXES):
            rng=random.Random(seed+i);size=12000
            save(phase+'-'+m,[record(size,m,rng,permutation=False,repetitions=(425,280,75)[i])])
    (root/'manifest.json').write_text(json.dumps(manifest,sort_keys=True,indent=2)+'\n')

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--out',type=Path,required=True);generate(p.parse_args().out)
