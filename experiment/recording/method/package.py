"""Export just the standalone experiment and one complete, verified report for publication."""

import argparse
from pathlib import Path
import shutil
import re
import tempfile
from archive import ROOT, require
from suite_worker import WORKLOADS, native
from source_inventory import inventory


def export(report, dest, jobs):
    m = native.load(report / "campaign.json")
    require(
        m["complete_matrix"]
        and m["workloads"] == list(WORKLOADS)
        and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}", m["id"]),
        "choose a full nine-workload report",
    )
    require(
        all(Path(f).name == f for f in (*m["files"], *m["registration_source"], *m.get("independent_replays", {}))),
        "unexpected report path",
    )
    require(
        not dest.exists() and dest.parent.is_dir() and ROOT != dest and ROOT not in dest.parents,
        "choose a new directory outside experiment/",
    )
    with tempfile.TemporaryDirectory(dir=dest.parent) as temp:
        base = Path(temp) / "release"
        base.mkdir()
        for filename in (*inventory(), "source-manifest.json"):
            src = ROOT / filename
            out = base / "experiment" / filename
            out.parent.mkdir(exist_ok=True, parents=True)
            shutil.copy2(src, out)
        output = base / "report" / m["id"]
        output.mkdir(parents=True)
        for filename in (
            "campaign.json",
            *m["files"],
            *m["registration_source"],
            *m.get("independent_replays", {}),
            "figure.sha256",
            "footprint-runtime.png",
        ):
            shutil.copyfile(report / filename, output / filename)
        for name in m["workloads"]:
            shard = report / "evidence" / name
            files = native.load(shard / "manifest.json")["parts"]
            target = output / "evidence" / name
            target.mkdir(parents=True)
            for file in ["manifest.json", "records.json", *(p["file"] for p in files)]:
                require(Path(file).name == file, "unexpected packet name")
                shutil.copyfile(shard / file, target / file)
        run_id = m["id"]
        next_id = "replication-02" if run_id == "replication-01" else "replication-01"
        source = (
            "This run used archived model answers and made zero provider submissions."
            if m["mode"] == "rehearse"
            else "This run used fresh provider requests."
        )
        (base / "README.md").write_text(
            f"# The Big Experiment\n\n"
            f"Sol Pro and Terra Pro compete with GCC on nine routines. "
            f"{source} [Read the report](report/{run_id}/RESULTS.md) · "
            f"[Inspect all {m['slots']} draws](report/{run_id}/draws.md)\n\n"
            f"Verify the saved results offline with Python 3.9 or newer.\n\n"
            f"```sh\npython3 -B experiment/verify.py report/{run_id} --jobs 3\n```\n\n"
            f"After [preparing the lab](experiment/README.md#prepare-the-lab), "
            f"run a fresh, paid comparison from this directory. "
            f"It writes `report/{next_id}/RESULTS.md`.\n\n"
            f"```sh\npython -B experiment/run.py fresh --id {next_id} --cpu 1\n```\n\n"
            f"The [experiment guide](experiment/README.md) also covers the model-free rehearsal, "
            f"native witness replay and proof replay.\n"
        )
        import subprocess, os, sys

        env = {
            k: v
            for k, v in os.environ.items()
            if k not in ("PYTHONPATH", "PYTHONHOME", "OPENAI_API_KEY", "OPENAI_PROJECT_ID")
        }
        subprocess.run(
            [sys.executable, "-B", base / "experiment/verify.py", output, "--jobs", str(jobs)],
            env=env,
            cwd=base,
            check=True,
        )
        base.rename(dest)
    print(dest)


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("report", type=Path)
    p.add_argument("destination", type=Path)
    p.add_argument("--jobs", type=int, default=1)
    a = p.parse_args()
    export(a.report.resolve(), a.destination.resolve(), a.jobs)
