"""Rehearse the full-output oracle with a multiprecision implementation dropping a high carry."""
import argparse
import hashlib
import json
from pathlib import Path
import platform
import subprocess
import tempfile

HERE = Path(__file__).resolve().parents[1]

def check(corpus, out):
    source = (HERE/'target.c').read_text()
    before, after = 'cl += lpl < rl;', '/* missing destination-overflow carry */'
    if source.count(before) != 1: raise ValueError('upstream multiplication changed')
    mutant = source.replace(before,after)
    rows = {}
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp); trial=root/'target.c'; trial.write_text(mutant)
        for label,target in [('baseline',HERE/'target.c'),('drop_high_carry',trial)]:
            exe=root/label
            subprocess.run(['gcc','-O2','-DNDEBUG','-I',str(HERE),str(HERE/'driver.c'),str(target),'-o',str(exe)],check=True)
            rows[label] = {}
            for name in ('ordinary','audit'):
                inp=(corpus/(name+'.in')).read_bytes();gold=(corpus/(name+'.out')).read_bytes()
                result=subprocess.run([exe],input=inp,capture_output=True,timeout=20)
                rows[label][name]={'returncode':result.returncode,'input_sha256':digest(inp),'oracle_sha256':digest(gold),'output_sha256':digest(result.stdout),
                                   'bytes':len(result.stdout),'first_different_byte':next((i for i,(a,b) in enumerate(zip(result.stdout,gold)) if a!=b),min(len(result.stdout),len(gold)) if len(result.stdout)!=len(gold) else None),'matches':result.returncode==0 and result.stdout==gold}
    if not all(v['matches'] for v in rows['baseline'].values()) or any(v['matches'] for v in rows['drop_high_carry'].values()):raise ValueError('expected original success and planted failure')
    out.write_text(json.dumps({'status':'passed','mutation':'drop carry out of adding the destination limb','before':before,'after':after,
        'base_source_sha256':digest(source.encode()),'mutant_source_sha256':digest(mutant.encode()),'compiler':subprocess.check_output(['gcc','--version'],text=True).splitlines()[0],
        'machine':platform.machine(),'cases':rows},sort_keys=True,indent=2)+'\n')

def digest(data):return hashlib.sha256(data).hexdigest()

if __name__=='__main__':
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('--corpus',required=True,type=Path);ap.add_argument('--out',required=True,type=Path);args=ap.parse_args();check(args.corpus,args.out)
