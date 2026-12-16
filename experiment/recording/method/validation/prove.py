"""Discharge each applicable proof on the linked routines that passed ordinary checks."""
import argparse
import os
from pathlib import Path
import subprocess
import sys
import time

import native


def prove(root, work, refresh=False):
    root = root.resolve()
    summary = native.load(root/'native-summary.json')
    arms = summary['arms'][2:]
    os.environ.update(BENCH_ARMS=','.join(summary['arms']), BENCH_AUDIT_ROOT=str(root))
    import symbolic
    marker = root/'proof-outcomes.json'
    if marker.exists() and not refresh:
        return
    outcomes = {}
    started = time.time()
    if work in symbolic.WORKS and arms:
        folder = root/work/'symbolic'
        bounded = symbolic.run(work, folder, selected=arms)['arms']
        if work == 'mini-gmp-addmul':
            dest = root/'product-proof/products.json'
            if not dest.is_file():
                subprocess.run([sys.executable,'-B',Path(__file__).parent/'proofs/products.py',root],check=True)
            products = native.load(dest)['arms']
        for arm, rec in bounded.items():
            expected = set(symbolic.domains(work))
            shapes = {tuple(r['shape']):r['answer']=='unsat' for r in rec['cases']}
            if set(shapes) != expected or len(shapes)!=len(rec['cases']):
                raise ValueError('incomplete or repeated bounded proof domain')
            elapsed = rec['elapsed_s']
            if work == 'webp-green':
                from proofs.pixel_stores import run
                dest = root/'pixel-proof'/arm/'stores.json'
                if not dest.is_file():run(root,arm)
                for row in native.load(dest)['cases']:
                    elapsed += row.get('elapsed_s',0)
                    if row.get('claim',{}).get('z3')=='unsat' and row.get('control',{}).get('z3')=='sat':
                        shapes[tuple(row['shape'])]=True
            if work == 'mini-gmp-addmul':
                for row in products[arm]:
                    elapsed += row['elapsed_s']
                    if row['z3']==row['cvc5']=='unsat':shapes[tuple(row['shape'])]=True
            negative = (rec.get('negative') or {}).get('answer')=='sat'
            missing = [shape for shape,closed in shapes.items() if not closed]
            good = negative and not missing
            details = {'domain_cases':len(shapes),'open_cases':missing,'false_condition_detected':negative}
            if work=='croaring-search':
                full = root/'search-proof'/arm/'verdict.json'
                schema = Path(__file__).parent/'proofs/search-schemas'/(rec['text']['sha256']+'.json')
                assigned = root/'assigned-search-proofs.json'
                if assigned.exists() and arm in native.load(assigned):
                    # A distributed lab run writes a complete, identity-checked directory atomically.
                    # Standalone runs, including native replay, compute every proof locally.
                    deadline = started + 21600
                    while not full.is_file() and time.time() < deadline:
                        time.sleep(5)
                    if not full.is_file():
                        raise TimeoutError('missing the assigned lab proof for '+arm)
                if not full.is_file() and schema.is_file():
                    from proofs.search_ranges import run as induct
                    induct(root,arm,native.load(schema))
                induction = native.load(full) if full.exists() else {'status':'inconclusive','reason':'no discharged full-range invariant for this linked search implementation'}
                if full.exists() and induction['elf_sha256']!=rec['elf_sha256']:raise ValueError('induction proof identity')
                good = good and induction['status']=='passed'
                details['full_range_induction'] = induction
                elapsed += induction.get('elapsed_s',0)
            outcomes[arm]={'status':'passed' if good else 'inconclusive','elf_sha256':rec['elf_sha256'],'elapsed_s':elapsed,**details}
    elif work=='musl-scalbn' and arms:
        from proofs.normal_scale import run
        dest=root/'normal-scale/normal.json'
        if not dest.exists():run(root)
        for arm, row in native.load(dest)['arms'].items():
            if arm not in arms:continue
            good=all(row.get('claim',{}).get(s)=='unsat' and row.get('control',{}).get(s)=='sat' for s in ('z3','cvc5'))
            outcomes[arm]={**row,'status':'passed' if good else 'inconclusive'}
    else:
        outcomes={arm:{'status':'not_applicable','elapsed_s':0} for arm in arms}
    native.dump(marker,{'arms':outcomes,'started_epoch':started,'ended_epoch':time.time()})


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('work');parser.add_argument('root',type=Path);parser.add_argument('--refresh',action='store_true')
    args=parser.parse_args();prove(args.root,args.work,args.refresh)
