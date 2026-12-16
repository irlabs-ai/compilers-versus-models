"""Identify the executable protocol and check the pinned answer fixtures."""

from archive import ROOT, digest, require
from lab_prepare import sources, fingerprint
from suite_worker import WORKLOADS, native


def rules():
    names = [
        "register.json",
        "protocol.md",
        "analysis-plan.md",
        "measurements.py",
        "baseline_checks.py",
        "publication.py",
        "condition_results.py",
        "recorded_method.py",
        "verify.py",
        "figure.py",
        "requirements-report.txt",
        "audit_window.py",
        "run.py",
        "preconditions.py",
        "source_inventory.py",
        "provider.py",
        "rehearsal.py",
        "prompt_rehearsal.py",
        "identity.py",
        "archive.py",
        "lab_prepare.py",
        "preflight.py",
        "suite_worker.py",
        "compiler_only.py",
        "trace_edits.py",
        "metrics.py",
        "footprint.py",
        "validation",
        "harness",
        "workloads",
        "fixture-hashes.json",
    ]
    return fingerprint(sources(names))


def check_fixtures(names=WORKLOADS):
    manifest = native.load(ROOT / "fixture-hashes.json")
    require(set(manifest) == set(WORKLOADS), "rehearsal fixture roster")
    for name in names:
        require(
            digest(ROOT / "fixtures" / (name + ".json")) == manifest[name],
            "changed answer fixture " + name,
        )
