"""Run the nine-workload comparison on the lab and publish its evidence to report/."""

import argparse
from contextlib import nullcontext
from datetime import datetime, timezone
import fcntl
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from unittest.mock import patch
from archive import ROOT, digest, require
from identity import rules, check_fixtures
from lab_prepare import clean_env, machine, prepare
from provider import arguments, submit, verify_chains
from rehearsal import exchange
from preconditions import preconditions
from audit_window import run_stages
from suite_worker import WORKLOADS, bench, native, request
import transport


def stamp(path):
    if not path.exists():
        path.write_text(datetime.now(timezone.utc).isoformat() + "\n")


def check_saved_report(base, destination, config):
    for name in config["workloads"]:
        packet = destination / "evidence" / name
        if not packet.exists():
            continue
        message = f"{destination} already contains {name}. Use a new ID or resume with its original local-runs directory."
        require((base / "run-config.json").is_file(), message)
        manifest = native.load(packet / "manifest.json")
        require(all(manifest[k] == config[k] for k in ("id", "mode", "rules_sha256", "cpu")), message)
        require(digest(packet / "records.json") == manifest["records_sha256"], message)
        attempts = native.load(packet / "records.json")["attempts"]
        require({attempt["draw"] for attempt in attempts} == set(bench.prompts.slots(base / name)), message)
        for attempt in attempts:
            index = attempt["attempt"]
            require(index in (1, 2), message)
            receipt = base / name / "attempts" / attempt["draw"] / f"{index:02}" / "receipt.json"
            require(receipt.is_file() and digest(receipt) == attempt["receipt_sha256"], message)


def checked(argv, extra=None):
    subprocess.run(
        [str(a) for a in argv], cwd=ROOT, env={**clean_env(), **(extra or {})}, check=True
    )


def provider_stage(mode, run, work, signature):
    mock = mode == "rehearse"
    with (
        (
            patch.dict(
                os.environ,
                {
                    "OPENAI_API_KEY": "in-process-only",
                    "OPENAI_PROJECT_ID": "rehearsal",
                    "EXPERIMENT_TAG": transport.DEFAULT_TAG,
                },
            )
            if mock
            else nullcontext()
        ),
        exchange(run, work) if mock else nullcontext(),
    ):
        for model in set(request.MODEL_IDS.values()):
            if not all((run / a / "attempt-chain.json").is_file() for a in bench.prompts.slots(run)):
                status, headers, data = transport._exchange(
                    "GET", "/v1/models/" + model, transport.auth_headers()
                )
                import json

                require(
                    status == 200
                    and json.loads(data)["id"] == model
                    and headers["project_returned"] in (None, os.environ["OPENAI_PROJECT_ID"]),
                    "provider preflight " + model,
                )
        submit(run, work, mode, signature)
    verify_chains(run, work, mode, signature)


def compare(mode, run, work, cpu, solver, signature):
    stamp(run / "started-utc.txt")
    prepare(run, work, cpu, solver)
    if work == "croaring-search" and not (run / "induction-controls/results.json").exists():
        checked(
            [solver, "-B", ROOT / "validation/fresh_controls.py", run, run / "induction-controls"]
        )
    from prompt_rehearsal import check as check_interfaces
    check_interfaces(run, work)
    provider_stage(mode, run, work, signature)
    score_candidates(run, work, cpu, solver)


def score_candidates(run, work, cpu, solver):
    log = {"BENCH_COMMAND_LOG": str(run / "candidate-commands.jsonl")}
    pin = ["taskset", "-c", str(cpu)]
    checked(
        [
            sys.executable,
            "-B",
            ROOT / "suite_worker.py",
            "assess",
            "--run",
            run,
            "--workload",
            work,
            "--cpu",
            cpu,
        ],
        log,
    )
    run_stages(
        run,
        [
            (
                "candidate-audit/native-summary.json",
                [*pin, solver, "-B", ROOT / "validation/driver.py", "candidates", work, run],
                {},
            ),
            (
                "traces/summary.json",
                [*pin, sys.executable, "-B", ROOT / "trace_edits.py", work, run],
                log,
            ),
            (
                "candidate-audit/proof-outcomes.json",
                [*pin, solver, "-B", ROOT / "validation/prove.py", work, run / "candidate-audit"],
                {},
            ),
        ],
        diagnostics=True,
    )
    checked([*pin, sys.executable, "-B", ROOT / "validation/behavior_check.py", "reserve", run, work])
    checked(
        [
            *pin,
            sys.executable,
            "-B",
            ROOT / "validation/score.py",
            "measure",
            run,
            work,
            "--proof-python",
            solver,
        ]
    )
    stamp(run / "ended-utc.txt")


def campaign(args):
    require(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}", args.id), "invalid campaign ID")
    machine(args.cpu)
    names = [w for w in WORKLOADS if not args.workload or w in args.workload]
    signature = rules()
    base = ROOT / "local-runs" / args.id
    base.mkdir(parents=True, exist_ok=True)
    config = {
        "id": args.id,
        "mode": args.mode,
        "rules_sha256": signature,
        "cpu": args.cpu,
        "workloads": names,
        "release_sha256": native.digest(ROOT / "source-manifest.json"),
    }
    if args.mode == "rehearse":
        check_fixtures(names)
    preconditions(args, names)
    with (
        (base / "controller.lock").open("a") as lock,
        (Path(tempfile.gettempdir()) / f"big-experiment-{os.getuid()}-cpu{args.cpu}.lock").open(
            "a"
        ) as core,
    ):
        for file in (lock, core):
            fcntl.flock(file, fcntl.LOCK_EX | fcntl.LOCK_NB)
        check_saved_report(base, args.report_root / args.id, config)
        transport.save_json(base / "run-config.json", config)
        for name in names:
            run = base / name
            run.mkdir(exist_ok=True)
            print(name, run, flush=True)
            compare(args.mode, run, name, args.cpu, args.proof_python, signature)
            from publication import publish_work

            publish_work(base, args.report_root / args.id, name, config)
        from publication import assemble

        destination = args.report_root / args.id
        assemble(destination, names)
        from verify import verify

        verify(destination, 1)
    print(args.report_root / args.id / "RESULTS.md", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="mode", required=True)
    for mode, help in [
        ("rehearse", "use bundled answer text with an in-process provider"),
        ("fresh", "submit paid requests to both registered models"),
    ]:
        p = sub.add_parser(mode, help=help)
        p.add_argument(
            "--id", required=True, help="new campaign identifier, or the same ID to resume"
        )
        p.add_argument("--cpu", type=int, default=1)
        p.add_argument("--proof-python", default=sys.executable)
        p.add_argument("--report-root", type=Path, default=ROOT.parent / "report")
        p.add_argument(
            "--workload",
            action="append",
            choices=WORKLOADS,
            help="optional workload shard; default runs all nine",
        )
    p = sub.add_parser(
        "recover", help="poll an indeterminate paid attempt by its original provider response ID"
    )
    p.add_argument("--id", required=True)
    p.add_argument("workload", choices=WORKLOADS)
    p.add_argument("arm", choices=bench.prompts.SLOTS)
    p.add_argument("attempt", type=int, choices=(1, 2))
    p.add_argument("response_id")
    args = parser.parse_args()
    if args.mode == "recover":
        require(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}", args.id), "invalid campaign ID")
        base = ROOT / "local-runs" / args.id
        config = native.load(base / "run-config.json")
        require(config["mode"] == "fresh" and config["rules_sha256"] == rules(), "wrong campaign")
        machine(config["cpu"])
        slot = arguments(
            base / args.workload, args.workload, args.arm, args.attempt, known_id=args.response_id
        )
        print(request.run(slot)["status"])
        return
    args.report_root = args.report_root.resolve()
    campaign(args)


if __name__ == "__main__":
    main()
