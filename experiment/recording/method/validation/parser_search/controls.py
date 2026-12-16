"""Check that real parser schedules expose a wrong resume position and a stray token-slot store."""
import argparse
import gzip
import hashlib
from pathlib import Path
import struct
import subprocess

from search import cases,SEEDS
ROOT=cases.ROOT
import native
from run import retain_witness


def rows(data):
    offset=0
    while offset<len(data):
        size,steps,_=struct.unpack_from('<III',data,offset);end=offset+12+size+8*steps
        if end>len(data):raise ValueError('truncated search record')
        yield data[offset:end],None
        offset=end


def run(root):
    base=root/'parser-search';dest=root/'parser-controls';dest.mkdir();work=ROOT/'workloads/jsmn'
    manifest={'checker_sha256':native.digest(Path(__file__)),'source_sha256':native.digest(Path(__file__).with_name('fault.c')),'faults':{}}
    lane=base/str(SEEDS[0]);batch=native.load(lane/'lane.json')['batches'][0]
    with gzip.open(lane/'input.gz','rb') as f: data=f.read(batch['bytes']['input'])
    if hashlib.sha256(data).hexdigest()!=batch['hashes']['input']:raise ValueError('bad search batch')
    for code,label in enumerate(('resume-position','unused-token'),1):
        exe=dest/label
        subprocess.run(['gcc','-O2','-std=gnu11','-fPIE','-pie','-I',str(work/'upstream'),'-DDEFECT='+str(code),str(work/'probe.c'),str(Path(__file__).with_name('fault.c')),str(cases.ARTIFACTS/'O0.o'),'-Wl,--wrap=jsmn_parse,-z,relro,-z,now,-z,noexecstack,--build-id=none','-o',str(exe)],check=True)
        exes={a:root/'jsmn/probes'/a for a in ('O0','O3')};exes[label]=exe
        witness=retain_witness(dest/(label+'-witness'),'probe',list(rows(data)),exes,label)
        if not witness or witness['cases']!=1: raise ValueError('failed to detect planted fault: '+label)
        manifest['faults'][label]={'exe_sha256':native.digest(exe),'witness':witness}
    native.dump(dest/'controls.json',manifest)

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('run',type=Path);run(p.parse_args().run.resolve())
