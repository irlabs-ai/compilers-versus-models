"""Verify the declared environment before reserving any paid attempt."""

from importlib.metadata import version
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from archive import ROOT, require
from lab_prepare import clean_env
from source_inventory import inventory
from suite_worker import WORKLOADS


def solver_versions():
    versions = {}
    for path in (ROOT / "validation/requirements-proof.txt", ROOT / "validation/requirements.txt"):
        for line in path.read_text().splitlines():
            if "==" not in line or line.split("==")[0] not in {
                "angr",
                "archinfo",
                "capstone",
                "claripy",
                "cvc5",
                "pyvex",
                "z3-solver",
            }:
                continue
            name, pinned = line.split("==")
            actual = version(name)
            require(actual == pinned, f"{name} {actual}, expected {pinned}")
            versions[name] = actual
    import angr, cvc5, z3

    return versions


def preconditions(args, names):
    inventory(names)
    if args.mode == "fresh":
        require(
            os.environ.get("OPENAI_API_KEY") and os.environ.get("OPENAI_PROJECT_ID"),
            "set OPENAI_API_KEY and OPENAI_PROJECT_ID on the lab",
        )
    if len(names) == len(WORKLOADS):
        import matplotlib

        matplotlib.use("Agg")
        from matplotlib import pyplot

        require(
            version("matplotlib") == "3.9.4",
            "install requirements-report.txt in the controller environment",
        )
    if any(w in names for w in ("croaring-search", "mini-gmp-addmul", "webp-green", "musl-scalbn")):
        subprocess.run([args.proof_python, "-B", __file__], env=clean_env(), check=True)
    args.report_root.mkdir(exist_ok=True, parents=True)
    with tempfile.TemporaryFile(dir=args.report_root):
        pass


if __name__ == "__main__":
    solver_versions()
