"""Enforce the registered wall-time limit for a workload's candidate audit stages."""

import os
import signal
import subprocess
import time
from archive import ROOT, digest, require
from lab_prepare import clean_env
from suite_worker import native
import transport

STAGES = ("deep native checks", "changed-instruction traces", "registered proofs")


def identity(run):
    return {
        "seconds": native.load(ROOT / "register.json")["audit_budget_seconds_per_workload"],
        "assessment_sha256": digest(run / "comparison/assessment.json"),
        "control_sha256": digest(run / "control-audit/native-summary.json"),
    }


def limited(run):
    marker = run / "audit-limit.json"
    if not marker.exists():
        return None
    freeze = native.load(run / "audit-window.json")
    value = native.load(marker)
    require(
        all(freeze[k] == v for k, v in identity(run).items())
        and value["window_sha256"] == digest(run / "audit-window.json")
        and value["stage"] in STAGES
        and value["at_ns"] >= freeze["started_ns"] + freeze["seconds"] * 10**9,
        "invalid audit budget record",
    )
    return value["stage"]


def diagnostic_failure(run, label):
    return run / ("diagnostic-" + label.replace(" ", "-") + ".json")


def run_stages(run, stages, *, diagnostics=False):
    if limited(run):
        return
    record = identity(run)
    path = run / "audit-window.json"
    started = native.load(path)["started_ns"] if path.exists() else time.time_ns()
    transport.save_json(path, dict(record, started_ns=started))
    end = started + record["seconds"] * 10**9
    require(len(stages) == len(STAGES), "audit stage roster")
    for label, (completion, cmd, extra) in zip(STAGES, stages):
        if (run / completion).is_file() or (diagnostics and diagnostic_failure(run, label).is_file()):
            continue
        remaining = (end - time.time_ns()) / 10**9
        if remaining > 0:
            proc = subprocess.Popen(
                [str(a) for a in cmd],
                env={**clean_env(), **extra},
                cwd=ROOT,
                start_new_session=True,
            )
            try:
                status = proc.wait(timeout=remaining)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                proc.wait()
            else:
                if status:
                    if diagnostics and label != "deep native checks":
                        transport.save_json(diagnostic_failure(run, label),
                                            {"stage": label, "exit": status, "started_ns": started})
                        continue
                    raise subprocess.CalledProcessError(status, cmd)
                require((run / completion).exists(), "missing completed audit stage " + label)
                continue
        transport.save_json(
            run / "audit-limit.json",
            {"stage": label, "at_ns": time.time_ns(), "window_sha256": digest(path)},
        )
        return
