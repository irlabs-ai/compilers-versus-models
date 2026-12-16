from pathlib import Path
import hashlib
import json
import sys

ROOT = Path(__file__).resolve().parent
REG = ROOT.parent
sys.path.insert(0, str(REG))
from archive import digest, require
from suite_worker import native
import footprint


def sha(data):
    return hashlib.sha256(data).hexdigest()


def read(path):
    return json.loads(path.read_bytes())


def target(run, arm):
    if arm in ('O0', 'O3'):
        exe = run/'build'/arm
        obj = run/'build'/(arm+'.target.o')
    else:
        directory = run/'comparison'/(arm+'-candidate')
        exe, obj = directory/'candidate.bin', directory/'target.o'
        evidence = read(run/'comparison/assessment.json')['materialization'][arm]
        require(digest(exe)==evidence['sha256'] and digest(obj)==evidence['object_sha256'], 'timed candidate identity')
    return exe, Path(str(exe)+'.full'), obj


def text_at(exe, address, size):
    sec = footprint.sections(exe)['.text']
    require(sec[3]<=address and address+size<=sec[3]+sec[5], 'target outside executable text')
    pos = sec[4] + address - sec[3]
    return exe.read_bytes()[pos:pos+size]


def symbol_bytes(full, symbol, stripped=None):
    addr, size = footprint.functions(full)[symbol]
    data = text_at(full, addr, size)
    if stripped: require(data==text_at(stripped,addr,size), 'stripped and symbolized instructions differ')
    return addr, data


