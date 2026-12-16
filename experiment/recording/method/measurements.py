"""Rebuild the tables and report from raw lab records or the published packets."""
import argparse
import csv
import json
import math
from pathlib import Path
import random
import statistics
from archive import ROOT, require
from suite_worker import WORKLOADS, bench, native, timing
import footprint
import metrics

DISPLAY={'adler32':'Adler-32','jsmn':'jsmn','bzip2':'bzip2 MTF','csparse-dfs':'CSparse DFS','mini-gmp-addmul':'mini-GMP','musl-scalbn':'musl scalbn','flac-restore':'FLAC restore','croaring-search':'CRoaring search','webp-green':'WebP green'}


def absolute_interval(raw,mixes):
    rng=random.Random(435991);median=statistics.median;values=[]
    for _ in range(2000):values.append(statistics.geometric_mean(median(rng.choices(raw[m],k=len(raw[m]))) for m in mixes)/1e6)
    values.sort(); return [timing._percentile(values,p) for p in (.025,.975)]


def family_time_interval(samples):
    rng=random.Random(190431)
    estimates=sorted(statistics.median(rng.choices(samples,k=len(samples)))/1e6 for _ in range(2000))
    return [timing._percentile(estimates,p) for p in (.025,.975)]


def collect(run,name,rows,ranges,families):
    load=native.load;build=load(run/'build/manifest.json');precision=load(run/'precision.json'); models=all((run/a/'receipt.json').is_file() for a in bench.prompts.slots(run))
    stage='comparison' if models and (run/'comparison/assessment.json').is_file() else 'compiler-only'
    info=load(run/stage/'assessment.json');mixes=info['mixes'];summaries={p:load(run/stage/p/'timing.json') for p in bench.SEEDS}
    checks=load(run/'control-audit/native-summary.json')['fixed']; fixed=[run/'build'/f for f in build['fixed']]
    labels=[*info['controls'],*(bench.prompts.slots(run) if models else ())];sizes={}
    for label in labels:
        exe=run/'build'/label if label in info['controls'] else run/'comparison'/(label+'-candidate')/'candidate.bin'
        obj=run/'build'/(label+'.target.o') if label in info['controls'] else exe.with_name('target.o')
        if (label in info['controls'] or label in info.get('materialization', {})) and exe.is_file() and Path(str(exe)+'.map').is_file():sizes[label]=footprint.measure(exe,obj,build['symbol'],fixed)
    ranges[name]=sizes
    logs={p:[json.loads(line) for line in (run/stage/p/'samples.jsonl').read_text().splitlines()] for p in bench.SEEDS}
    audited = metrics.audits(run,name,info) if stage=='comparison' else {}
    seen_elves = {}
    material_times = metrics.optional(run/stage/'materialization-times.json')
    for label in labels:
        gcc=label in info['controls'];size=sizes.get(label,{})
        row={'workload':name,'variant':label,'timing_cohort':stage,'elf_sha256':size.get('elf_sha256'),'status':'compiler control' if gcc else info['checks'][label]['status'], 'production_s':build['median_seconds'].get(label)}
        row.update(audited.get(label,{}))
        for k in ('code_bytes','rodata_bytes','footprint_bytes','file_bytes'):row[k]=size.get(k)
        if size:
            row['linked_target_sha256']=size['linked_target_sha256']
            row['exact_O0_target']=bool(size['linked_target_sha256'] and size['linked_target_sha256']==sizes['O0']['linked_target_sha256'])
            row['same_elf_as']=seen_elves.get(size['elf_sha256'])
            seen_elves.setdefault(size['elf_sha256'],label)
        for ref in ('O0','O3'):
            for k in ('code_bytes','footprint_bytes'):
                a=size.get(k);b=sizes[ref].get(k);row[f'{k}_delta_{ref}']=None if a is None or b is None else a-b
                row[f'{k}_pct_{ref}']=None if a is None or not b else (a/b-1)*100
        for phase,s in summaries.items():
            if label not in s['speedups']:continue
            raw={m:[log['elapsed_ns'] for log in logs[phase] if log['phase']=='timed' and log['variant']==label and log['input']==m and log['status']=='pass'] for m in mixes}
            for mix in mixes:
                fam={'workload':name,'variant':label,'phase':phase,'family':mix,'median_ms':s['median_ms'][label][mix]}
                fam['median_lo95_ms'],fam['median_hi95_ms']=family_time_interval(raw[mix])
                for ref in info['controls']:
                    cmp=s['speedups'][label][ref];fam[f'ratio_vs_{ref}']=cmp['by_input'][mix];fam[f'lo95_vs_{ref}'],fam[f'hi95_vs_{ref}']=cmp['by_input_ci95'][mix]
                families.append(fam)
            for ref in info['controls']:
                ratio=s['speedups'][label][ref];row[f'{phase}_vs_{ref}']=ratio['ratio'];row[f'{phase}_lo95_vs_{ref}'],row[f'{phase}_hi95_vs_{ref}']=ratio['ci95']
            if phase=='holdout':
                row['held_ms']=statistics.geometric_mean(s['median_ms'][label].values());row['held_lo95_ms'],row['held_hi95_ms']=absolute_interval(raw,mixes)
        if not gcc:
            receipt=load(run/label/'receipt.json');mat=info['materialization'].get(label,{})
            usage=receipt.get('usage') or {}
            row.update(request_id=receipt.get('request_id'),response_id=receipt.get('response_id'),model_requested=receipt.get('model_requested'),model_returned=receipt.get('model_returned'),response=receipt['status'],request_seconds=receipt['total_seconds'],request_started_utc=receipt['started_utc'],request_ended_utc=receipt['ended_utc'],input_tokens=usage.get('input_tokens'),output_tokens=usage.get('output_tokens'),cached_input_tokens=(usage.get('input_tokens_details') or {}).get('cached_tokens'),reasoning_tokens=(usage.get('output_tokens_details') or {}).get('reasoning_tokens'))
            response_file=run/label/'response.json'
            response_error=(load(response_file).get('error') or {}) if response_file.exists() else {}
            row['provider_error']=receipt.get('error_code') or response_error.get('code')
            row['diagnostic']=info['checks'][label].get('diagnostic') or receipt.get('diagnostic')
            row['o0_build_s']=build['median_seconds']['O0'];row['listing_s']=build.get('prompt_seconds', {}).get(bench.prompts.condition(label), build['listing_seconds']);row['prepare_s']=load(run/label/'prepare-timing.json')['seconds'];row['assemble_link_strip_s']=material_times.get(label,mat.get('seconds'))
            row['marginal_s']=row['listing_s']+row['prepare_s']+row['request_seconds']+(row['assemble_link_strip_s'] or 0)
            row['attempt_total_s']=row['o0_build_s']+row['marginal_s'];row['production_s']=row['attempt_total_s'] if mat else None
            row['timing_win']=bool(all(row.get(p+'_lo95_vs_O3',0)>1.02 for p in bench.SEEDS));row['qualified']=row['status']=='verified' and row['timing_win']
            if row['status']=='verified' and 'held_ms' in row:
                s=summaries['holdout']['median_ms'];saving=statistics.mean(s['O3'][m]-s[label][m] for m in mixes)/1000
                row['seconds_saved_per_invocation']=saving
                if saving>0:
                    extra=row['production_s']-build['median_seconds']['O3'];row['break_even_invocations']=max(0,math.ceil(extra/saving))
                    if row['verification_observed_s'] is not None and audited['O3']['verification_observed_s'] is not None:
                        row['break_even_measured_verification']=max(0,math.ceil((extra+row['verification_observed_s']-audited['O3']['verification_observed_s'])/saving))
        rows.append(row)
    return {'name':name,'start_utc':(run/'started-utc.txt').read_text().strip() if (run/'started-utc.txt').is_file() else None,'end_utc':(run/'ended-utc.txt').read_text().strip() if (run/'ended-utc.txt').is_file() else None,'blocks':precision['blocks'],'aa':precision['intervals'],'control_suites':list(checks),'timed_launches':sum(l['phase']=='timed' for log in logs.values() for l in log),'planned':len(bench.prompts.slots(run)),'submitted':sum((run/a/'attempt.json').exists() for a in bench.prompts.slots(run)),'host':info['host']}


def binomial_interval(wins, draws):
    """Equal-tailed 95% Clopper–Pearson interval via inversion of binomial tails."""
    def quantile(k, target):
        lo,hi=0.,1.
        for _ in range(70):
            x=(lo+hi)/2
            cdf=sum(math.comb(draws,j)*x**j*(1-x)**(draws-j) for j in range(k+1))
            if cdf>target:lo=x
            else:hi=x
        return (lo+hi)/2
    return [quantile(wins-1,.975) if wins else 0.,quantile(wins,.025) if wins<draws else 1.]


