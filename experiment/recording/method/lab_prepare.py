"""Prepare the native measurement host and establish pre-submission controls."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
from archive import ROOT, digest, require
from suite_worker import WORKLOADS, native


def clean_env():
    return {
        k: v
        for k, v in os.environ.items()
        if k not in ("OPENAI_API_KEY", "OPENAI_PROJECT_ID", "PYTHONPATH", "PYTHONHOME")
    }


def sources(names):
    files = []
    for name in names:
        item = ROOT / name
        files.extend(sorted(p for p in item.rglob("*") if p.is_file()) if item.is_dir() else [item])
    return {
        p.relative_to(ROOT).as_posix(): digest(p)
        for p in files
        if "__pycache__" not in p.parts and p.suffix != ".pyc"
        and not any(part.startswith(".") for part in p.relative_to(ROOT).parts)
    }


def fingerprint(mapping):
    return hashlib.sha256(
        json.dumps(mapping, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


def machine(cpu):
    require(
        platform.system() == "Linux" and platform.machine() == "x86_64" and os.geteuid() != 0,
        "use an unprivileged x86-64 Linux lab account",
    )
    require(cpu in os.sched_getaffinity(0), "reserved CPU unavailable")
    base = Path("/sys/devices/system/cpu")
    siblings = (base / f"cpu{cpu}/topology/thread_siblings_list").read_text().strip()
    other = set()
    for part in siblings.split(","):
        bounds = list(map(int, part.split("-")))
        other.update(range(bounds[0], bounds[-1] + 1))
    other.discard(cpu)
    online = []
    for ix in sorted(other):
        state = base / f"cpu{ix}/online"
        if not state.exists() or state.read_text().strip() == "1":
            online.append(ix)
    require(
        not online,
        f"offline the SMT sibling(s) {online} of timing CPU {cpu}, or choose a single-threaded core",
    )
    return {"cpu": cpu, "siblings": siblings, "online_siblings": online, "isolated": True}


def prepare(run, name, cpu, solver):
    topology = machine(cpu)
    run.mkdir(parents=True, exist_ok=True)
    key = fingerprint(
        sources(
            [
                "register.json",
                "lab_prepare.py",
                "preflight.py",
                "compiler_only.py",
                "suite_worker.py",
                "harness",
                "validation",
                "workloads/" + name,
            ]
        )
    )
    record = {"controls_source_sha256": key, "topology": topology, "host": native.host(cpu)}
    marker = run / "control-environment.json"
    if marker.exists():
        require(native.load(marker) == record, "changed control source or lab host")
    else:
        native.dump(marker, record)
    native.dump(run / "topology.json", topology)
    for cmd in (
        [sys.executable, ROOT / "preflight.py", name, run, "--cpu", str(cpu)],
        [solver, ROOT / "validation/driver.py", "controls", name, run],
        [sys.executable, ROOT / "validation/behavior_check.py", "prepare", run, name],
        [sys.executable, ROOT / "compiler_only.py", name, run, "--cpu", str(cpu)],
    ):
        subprocess.run([cmd[0], "-B", *cmd[1:]], check=True, env=clean_env())


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("name", choices=WORKLOADS)
    p.add_argument("run", type=Path)
    p.add_argument("--cpu", type=int, default=1)
    p.add_argument("--proof-python", default=sys.executable)
    a = p.parse_args()
    prepare(a.run.resolve(), a.name, a.cpu, a.proof_python)
