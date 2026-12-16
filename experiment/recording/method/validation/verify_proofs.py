"""Verify archived proof identities, exact shapes, obligation hashes, and derived verdicts offline."""
import gzip
import hashlib
from pathlib import Path
import sys

import native
from symbolic import WORKS, domains


def require(ok, text):
    if not ok: raise ValueError(text)


def verify(root, work):
    summary=native.load(root/'native-summary.json');arms=summary['arms'][2:]
    result=native.load(root/'proof-outcomes.json')['arms']
    require(set(arms)==set(result),'proof roster differs from ordinary passes')
    checked=set()
    def goal(folder,h):
        if (folder,h) not in checked:
            require(len(h)==64 and all(c in '0123456789abcdef' for c in h),'invalid solver digest')
            require(hashlib.sha256(gzip.decompress((folder/(h+'.smt2.gz')).read_bytes())).hexdigest()==h,'altered solver input')
            checked.add((folder,h))
    if not arms:return
    if work not in (*WORKS,'musl-scalbn'):
        require(all(r['status']=='not_applicable' for r in result.values()),'unexpected proof claim');return
    if work=='musl-scalbn':
        normal=native.load(root/'normal-scale/normal.json')
        for a in arms:
            r=normal['arms'][a];good=True
            for label,want in [('claim','unsat'),('control','sat')]:
                if label not in r:good=False;continue
                goal(root/'normal-scale/goals',r[label]['sha256']);good=good and r[label]['z3']==r[label]['cvc5']==want
            require(r['elf_sha256']==native.digest(root/'artifacts'/(a+'.elf')) and (result[a]['status']=='passed')==good,'normal-scaling proof')
        return
    base=root/work/'symbolic'; rec=native.load(base/'symbolic.json');expected=set(domains(work));entries=native.load(root/'entrypoints.json')[work]
    require(set(rec['arms'])==set(arms),'bounded proof arm roster')
    for a in arms:
        r=rec['arms'][a];out=result[a];require(r['elf_sha256']==native.digest(root/'artifacts'/(a+'.elf'))==out['elf_sha256'] and r['text']==entries[a],'bounded proof identity')
        shapes={tuple(c['shape']): c['answer']=='unsat' for c in r['cases']};require(len(shapes)==len(r['cases']) and set(shapes)==expected,'bounded proof domains')
        for c in [*r['cases'],*([r['negative']] if r.get('negative') else [])]:
            if c['answer']!='unknown':require('smt_sha256' in c,'solver evidence missing')
            for k in ('smt_sha256','concrete_sha256'):
                if k in c:goal(base/'goals',c[k])
        if work=='webp-green':
            area=root/'pixel-proof'/a;pixel=native.load(area/'stores.json');require(pixel['elf_sha256']==out['elf_sha256'],'pixel proof identity')
            for v in pixel['cases']:
                key=tuple(v['shape']);require(key in expected,'pixel domain')
                if 'claim' in v:
                    for k in ('claim','control'):goal(area/'goals',v[k]['sha256'])
                    if v['claim']['z3']=='unsat' and v['control']['z3']=='sat':shapes[key]=True
        if work=='mini-gmp-addmul':
            area=root/'product-proof';products=native.load(area/'products.json')
            by_shape={tuple(c['shape']):c for c in r['cases']}
            for v in products['arms'][a]:
                key=tuple(v['shape']);require(v['original']==by_shape[key]['concrete_sha256'],'product projection input');goal(area/'goals',v['generalized'])
                if v['z3']==v['cvc5']=='unsat':shapes[key]=True
        good=(r.get('negative') or {}).get('answer')=='sat' and all(shapes.values())
        require(out['domain_cases']==len(expected) and {tuple(k) for k in out['open_cases']}=={k for k,v in shapes.items() if not v},'open proof obligations')
        if work=='croaring-search':
            ind=out['full_range_induction'];good=good and ind['status']=='passed'
            area=root/'search-proof'/a
            if (area/'verdict.json').is_file():
                require(native.load(area/'verdict.json')==ind and ind['elf_sha256']==r['elf_sha256'],'search induction verdict')
                from collections import Counter
                schema=native.load(area/'schema.json');require(schema['text_sha256']==r['text']['sha256'],'search cut coordinates')
                identity=native.load(area/'identity.json')
                require(identity['schema']==schema and identity['elf_sha256']==r['elf_sha256'] and identity['tools']==ind['tools'] and
                        all(identity[k]==ind[k] for k in ('checker_sha256','crosscheck_sha256')), 'full-range proof inputs')
                base_rows=[];edges={};phase_errors={};nonempty=True
                for phase in ['entry',*schema['cuts']]:
                    section=native.load(area/(phase+'.json'))
                    nonempty=nonempty and bool(section['obligations'])
                    if 'reason' in section:phase_errors[phase]=section['reason']
                    base_rows.extend(section['obligations']);edges[phase]=section['edges']
                reached={'entry'}
                for _ in range(len(edges)+1):reached.update(dest for phase in list(reached-{'return'}) for dest in edges[phase])
                require(phase_errors==ind['phase_errors'], 'undisclosed search phase errors')
                for q in base_rows:goal(area/'goals',q['sha256'])
                refinements=ind.get('refinements',[]);final=ind['obligations'];all_rows=[*final,*(g['original'] for g in refinements)]
                active=Counter((q['phase'],q['name'],q['sha256']) for q in base_rows)
                for part in refinements:
                    orig=part['original'];h=orig['sha256'];goal(area/'goals',h);key=(orig['phase'],orig['name'],h);require(active[key]>0,'unknown original induction obligation');active[key]-=1
                    level=orig['name'].count(' / ')+1
                    children=[q for q in all_rows if q.get('parent_sha256')==h and q['phase']==orig['phase'] and q['name'].startswith(orig['name']+' / ') and q['name'].count(' / ')==level]
                    if part['partition']=='first/end/interior × absent/present':partition_labels={f'{k}, hit={b}' for k in ('first','end','interior') for b in (0,1)}
                    else:
                        require(part['partition']=='insertion index in 16384-wide unsigned bands','unrecognized partition');partition_labels={f'rank {k}..{k+16383}' for k in range(0,65536,16384)}|{'rank 65536 or higher'}
                    require(len(children)==len(partition_labels) and {q['name'].split(' / ')[-1] for q in children}==partition_labels and Counter(part['children'])==Counter(q['sha256'] for q in children),'incomplete full-range rank partition')
                    active.update((q['phase'],q['name'],q['sha256']) for q in children)
                require(+active==Counter((q['phase'],q['name'],q['sha256']) for q in final),'missing induction obligation')
                for q in final:
                    goal(area/'goals',q['sha256'])
                    require(q['expected'] in ('sat','unsat') and all(q[k] in ('sat','unsat','unknown') for k in ('z3','cvc5')), 'unrecognized solver verdict')
                closed=(not phase_errors and nonempty and reached==set(edges)|{'return'} and
                        any(q['expected']=='sat' for q in final) and all(q['z3']==q['cvc5']==q['expected'] for q in final))
                require(ind['status']==('passed' if closed else 'inconclusive'), 'full-range proof outcome')
                provenance=area/'lab-host.json'
                if provenance.is_file():
                    host=native.load(provenance);packet=Path(__file__).resolve().parents[1]/'results/supplemental/search-aux-input.tgz'
                    require(host['arm']==a and host['ordinary_pass_confirmed'] and host['input_packet_sha256']==native.digest(packet), 'search worker input packet')
                    import tarfile
                    with tarfile.open(packet) as tar:
                        binary=tar.extractfile('evidence/artifacts/'+a+'.elf').read();checker=tar.extractfile('validation/proofs/search_ranges.py').read()
                        require(hashlib.sha256(binary).hexdigest()==r['elf_sha256'] and hashlib.sha256(checker).hexdigest()==ind['checker_sha256'], 'lab worker code or ELF')
            else:require(ind['status']=='inconclusive' and ind.get('reason'),'missing full-range evidence')
        require((out['status']=='passed')==good,'derived proof result')

if __name__=='__main__':verify(Path(sys.argv[1]),sys.argv[2])
