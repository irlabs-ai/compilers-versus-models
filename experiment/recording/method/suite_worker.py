"""Run a single selected workload within the nine-benchmark comparison."""

import argparse
from contextlib import contextmanager
import fcntl
import json
import os
from pathlib import Path
import subprocess
import sys
import uuid

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "harness"))
import abi_probe
import assembly
import assess
import bench
import native
import request
import timing
import evidence

WORKLOADS = (
    "adler32",
    "jsmn",
    "bzip2",
    "csparse-dfs",
    "mini-gmp-addmul",
    "musl-scalbn",
    "flac-restore",
    "croaring-search",
    "webp-green",
)


@contextmanager
def native_lock(run):
    with (
        (run / ".native.lock").open("a") as lock,
        (run / ".measurement-isolation").open("a") as isolation,
    ):
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        fcntl.flock(isolation, fcntl.LOCK_EX)
        yield


def preserve_partial(run, path):
    if path.exists():
        dest = run / "interrupted" / f"{path.name}-{uuid.uuid4().hex[:12]}"
        dest.parent.mkdir(exist_ok=True)
        path.rename(dest)
        print(f"Preserved an unfinished phase in {dest}", file=sys.stderr)


def ensure_phase(run, destination, marker, run_phase):
    if marker.is_file():
        try:
            record = native.load(marker)
        except (json.JSONDecodeError, UnicodeError):
            record = None
        if (
            isinstance(record, dict)
            and record
            and record.get("status") in (None, "completed", "passed")
        ):
            return
    preserve_partial(run, destination)
    run_phase()
    bench.require(
        marker.is_file() and isinstance(native.load(marker), dict),
        f"missing completion record: {marker}",
    )


def validate_phase(run, spec, cpu, phase):
    rec = native.load(run / phase / "assessment.json")
    bench.require(
        rec["mode"] == ("assess" if phase == "comparison" else "rehearse")
        and rec["status"] == "completed"
        and rec["workload"] == spec["name"]
        and rec["host"] == native.host(cpu)
        and rec["manifest_sha256"] == native.digest(run / "build/manifest.json")
        and rec["corpus_sha256"] == native.digest(run / "corpus-hashes.json"),
        f"{phase} is bound to a different build, corpus, or host",
    )


def run_controls(work, run, cpu):
    def command(script, *args):
        subprocess.run(
            [sys.executable, "-B", work / "controls" / script, *map(str, args)], check=True
        )

    dest = run / "abi"
    ensure_phase(run, dest, dest / "checks.json", lambda: abi_probe.probe(run, cpu, "comparison"))
    mutation = run / "mutation-checks.json"

    def check_mutation():
        if work.name in ("musl-scalbn", "flac-restore"):
            command("mutation.py", "--run", run)
        else:
            command("mutation.py", "--corpus", run / "corpus", "--out", mutation)

    ensure_phase(run, mutation, mutation, check_mutation)
    supplements = {
        "csparse-dfs": [("invalid-api", "checks.json", "invalid.py")],
        "mini-gmp-addmul": [("overlap-api", "checks.json", "overlap.py")],
    }
    for folder, marker, script in supplements.get(work.name, []):
        dest = run / folder
        ensure_phase(run, dest, dest / marker, lambda: command(script, "--run", run, "--cpu", cpu))
    if work.name == "croaring-search":
        marker = run / "high-insertions.json"
        ensure_phase(run, marker, marker, lambda: command("high_insertions.py", "--run", run, "--out", marker))


def run_worker(args):
    work = ROOT / "workloads" / args.workload
    spec = native.load(work / "spec.json")
    run = args.run.resolve()
    inside_package = ROOT in run.parents
    if (
        not args.run
        or run == ROOT
        or run in ROOT.parents
        or (inside_package and ROOT / "local-runs" not in run.parents)
    ):
        raise ValueError("choose a run under local-runs/ or an external output directory")
    run.mkdir(exist_ok=True, parents=True)
    assembly.require_linux()
    bench.require(os.geteuid() != 0, "use an unprivileged Linux account")
    with native_lock(run), timing._pinned(args.cpu):
        if args.action == "build":
            ensure_phase(
                run,
                run / "build",
                run / "build/manifest.json",
                lambda: bench.build(work, run, spec, args.cpu),
            )
        manifest = assess.verify_build(work, run)
        bench.require(
            manifest["spec"] == spec and manifest["workload"] == args.workload,
            "build belongs to another workload",
        )
        bench.require(manifest["cpu"] == args.cpu, "resume the build on the same logical CPU")
        if args.action == "build":
            return
        if args.action == "rehearse":
            ensure_phase(
                run,
                run / "rehearsal",
                run / "rehearsal/assessment.json",
                lambda: assess.assess(work, run, spec, args.cpu, "rehearse"),
            )
        validate_phase(run, spec, args.cpu, "rehearsal")
        if args.action == "rehearse":
            return
        ensure_phase(
            run,
            run / "comparison",
            run / "comparison/assessment.json",
            lambda: assess.assess(work, run, spec, args.cpu, "assess"),
        )
        validate_phase(run, spec, args.cpu, "comparison")
        run_controls(work, run, args.cpu)
        evidence.validate(work, run, args.verify_intervals)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("build", "rehearse", "assess"))
    parser.add_argument("--workload", choices=WORKLOADS, required=True)
    parser.add_argument(
        "--run",
        type=Path,
        required=True,
        help="directory for this workload in the current campaign",
    )
    parser.add_argument("--cpu", type=int, default=1)
    parser.add_argument("--verify-intervals", action="store_true")
    run_worker(parser.parse_args())
