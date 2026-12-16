"""Rehearse induction on an unfamiliar linear search and a changed equality branch."""
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
from common import ROOT, REG, digest, native, require
from search_certificate import certify
from campaign import launch
from suite_worker import assembly


def run(data, out):
    out.mkdir();record={}
    for label in ('correct','wrong'):
        prefix=out/label;prefix.mkdir();o=prefix/'scan.o';full=prefix/'scan.full';exe=prefix/'scan';subprocess.run(['gcc','-c','-fPIE',*(['-DWRONG'] if label=='wrong' else []),ROOT/'probes/scan.S','-o',o],check=True)
        subprocess.run(['gcc',*assembly.LDFLAGS,data/'build/driver.o',o,'-o',full],check=True);shutil.copy2(full,exe);subprocess.run(['strip',exe],check=True)
        proof=certify(exe,full,prefix/'induction',known=False);require(proof['status']==('passed' if label=='correct' else 'inconclusive'),'unexpected rehearsal verdict')
        inp=struct.pack('<3IHH',1,1,1,7,7);gold=struct.pack('<i',0);actual,n=launch(exe,inp);again,rep=launch(exe,inp);require(n['exit']==rep['exit']==0 and not n['stderr'] and not rep['stderr'] and actual==again and (actual==gold)==(label=='correct'),'control witness')
        record[label]={'elf':digest(exe),'input':inp.hex(),'expected':gold.hex(),'actual':actual.hex(),'run':n,'repeat':rep,'proof':proof}
    native.dump(out/'results.json',record)

if __name__=='__main__':
    import sys
    run(Path(sys.argv[1]),Path(sys.argv[2]))
