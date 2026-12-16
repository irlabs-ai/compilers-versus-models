"""Verify the distributed evidence and reconstruct the published tables offline."""

import argparse
from concurrent.futures import ProcessPoolExecutor
import csv
import gzip
import hashlib
import json
import math
import os
from pathlib import Path
import statistics
import subprocess
import sys
import tempfile
from archive import ROOT, digest, require
from recorded_method import behavioral_rules, registration_digest
from suite_worker import WORKLOADS, assess, bench, evidence, native, request
import audit
from audit_window import limited, diagnostic_failure


def verify_provider(run, arm, spec):
    slot = run / arm
    receipt, code = assess.verify_slot(run, spec, arm)
    if not receipt.get("response_id"):
        return
    raw = native.load(slot / "response.json")
    body = native.load(slot / "request.json")
    require(
        raw["id"] == receipt["response_id"]
        and raw["model"] == receipt["model_returned"] == body["model"]
        and raw.get("usage") == receipt.get("usage"),
        "return identity or usage mismatch",
    )
    require(
        raw.get("metadata") == body["metadata"]
        and all(raw["reasoning"].get(k) == v for k, v in body["reasoning"].items()),
        "return settings differ",
    )
    if raw["status"] == "completed":
        content = [
            part for item in raw["output"] if item["type"] == "message" for part in item["content"]
        ]
        if any(c["type"] == "refusal" for c in content):
            require(receipt["status"] == "refused", "refusal status")
        else:
            text = "".join(c["text"] for c in content if c["type"] == "output_text")
            require((slot / "response.txt").read_bytes() == text.encode(), "answer bytes changed")
            decoded, answer = request.decode_functions(text, [bench.prompts.interface(run, spec, arm)[2]])
            require(decoded["status"] == receipt["status"], "different answer outcome")
            if code is not None:
                require(answer == native.load(slot / "solution.json"), "decoded response differs")
    else:
        require(raw["status"] == receipt["status"], "different terminal provider outcome")


def verify_traces(run, name, info):
    import footprint, trace_edits

    traces = native.load(run / "traces/summary.json")
    mixes = info["mixes"]
    expected = {
        k
        for k in info["materialization"]
        if info["checks"][k].get("gates", {}).get("ordinary", {}).get("passed")
    }
    require(expected == set(traces["arms"]), "changed-site trace roster")
    for mix in mixes:
        input = run / "traces/inputs" / (mix + ".in")
        out = run / "traces/inputs" / (mix + ".out")
        original = run / "corpus" / ("screen-" + mix + ".in")
        v = traces["inputs"][mix]
        require(
            input.read_bytes() == trace_edits.representative(name, original)
            and [digest(x) for x in (original, input, out)]
            == [v[k] for k in ("source_sha256", "input_sha256", "output_sha256")],
            "representative trace input",
        )
    for a, t in traces["arms"].items():
        exe = run / "comparison" / (a + "-candidate") / "candidate.bin"
        require(t["elf_sha256"] == digest(exe), "traced ELF changed")
        addr, size = footprint.functions(Path(str(exe) + ".full"))[info["symbol"]]
        sh = footprint.sections(exe)[".text"]
        blob = exe.read_bytes()[sh[4] + addr - sh[3] : sh[4] + addr - sh[3] + size]
        rows = [(o, bytes.fromhex(b), text) for o, b, text in t["linked_instructions"]]
        require(
            b"".join(b for _, b, _ in rows) == blob
            and [o for o, _, _ in rows]
            == list(__import__("itertools").accumulate([0] + [len(b) for _, b, _ in rows[:-1]])),
            "archived disassembly does not cover linked bytes",
        )
        dead = trace_edits.unreachable_sites(addr, rows)
        require(
            dead == set(t["statically_unreachable_offsets"]), "static control flow classification"
        )
        offsets = {o for o, _, _ in rows}
        reached = set(
            info["checks"][a].get("gates", {}).get("coverage", {}).get("reached_offsets", [])
        )
        changed = set(t["changed_offsets"]) - set(t["alignment_offsets"])
        for section, tests in [("tests", t["tests"]), ("additional_tests", t["additional_tests"])]:
            for lane, rec in tests.items():
                d = run / "traces" / a
                if section == "additional_tests":
                    d = d / "deep"
                d = d / lane
                obs = native.load(d / "result.json")
                points = set()
                if obs["passed"]:
                    points = {
                        pc - rec.get("address", addr)
                        for pc in audit.trace_points(d / "profile.callgrind")
                    } & offsets
                require(
                    set(rec["reached"]) == points and rec["passed"] == obs["passed"],
                    "trace result conflicts with raw profile",
                )
                reached.update(points)
                if section == "tests":
                    require(
                        rec["changed_reached"] == len(points & changed), "changed family coverage"
                    )
        missed = changed - dead - reached
        require(missed == set(t["unreached_changed_offsets"]), "gap offsets differ")
        complete = (
            bool(changed)
            and not missed
            and all(x["passed"] for x in t["tests"].values())
            and all(t["tests"][m]["changed_reached"] for m in mixes)
        )
        require(t["complete"] == bool(complete), "changed-site verdict")


def verify_behavioral_gates(run, corpus):
    info = native.load(run / "comparison/assessment.json")
    scored = native.load(run / "comparison/behavior/results.json")
    materialized = set(info["materialization"])
    require(set(scored) == materialized | {"O0", "O3"}, "scored behavioral roster")
    permitted = set(info["controls"])
    for arm in materialized:
        gates = info["checks"][arm]["gates"]
        base_pass = True
        for name in ("ordinary", "audit", "memory", "witness", "memcheck"):
            row = gates[name]
            stream = corpus["streams"]["memory" if name == "memcheck" else name]
            passed = (row["returncode"] == 0 and row["stderr_bytes"] == 0
                      and row["stdout_bytes"] == stream["output_bytes"]
                      and row.get("stdout_sha256") == stream["output_sha256"])
            if name == "memcheck":
                folder = run / "comparison/checks" / arm / name
                require(native.load(folder / "result.json") == row, "Memcheck observation")
                if not row.get("diagnostic"):
                    passed = passed and not audit.memcheck_report(folder / "check.xml")
                else:
                    passed = False
            require(row["passed"] == passed, f"{arm} {name} native verdict")
            if not passed:
                base_pass = False
                break
        if base_pass and scored[arm]["passed"]:
            permitted.add(arm)
    for phase in bench.SEEDS:
        timing = native.load(run / "comparison" / phase / "timing.json")
        require(set(timing["commands"]) == permitted, phase + " timing eligibility")
        permitted -= set(timing["failures"])


def verify_core(run, name, signature):
    behavioral = behavioral_rules(signature)
    work = ROOT / "workloads" / name
    require((run / "behavior/freeze.json").exists() == behavioral, "behavioral protocol identity")
    if behavioral:
        subprocess.run([sys.executable, "-B", ROOT / "validation/behavior_check.py", "verify", run, name],
                       check=True)
    build = assess.verify_build(work, run)
    corpus = native.load(run / "corpus-hashes.json")
    if behavioral:
        verify_behavioral_gates(run, corpus)
    reh = native.load(run / "rehearsal/assessment.json")
    precision = native.load(run / "precision.json")
    spec = build["spec"]
    selected = native.load(run / "compiler-only/assessment.json")
    require(
        build["sources"] == bench.source_hashes(work) and spec == native.load(work / "spec.json"),
        "workload source or contract changed",
    )
    require(
        digest(run / "build/manifest.json")
        == selected["manifest_sha256"]
        == precision["manifest_sha256"]
        == reh["manifest_sha256"]
        and digest(run / "corpus-hashes.json")
        == selected["corpus_sha256"]
        == precision["corpus_sha256"]
        == reh["corpus_sha256"],
        "manifest binding",
    )
    require(
        registration_digest(signature) == precision["register_sha256"]
        and precision["blocks"] == reh["blocks"] == selected["blocks"],
        "registered precision",
    )
    require(digest(work / "corpus.py") == corpus["generator_sha256"], "wrong corpus generator")
    for key, desc in corpus["streams"].items():
        for role, ext in [("input", "in"), ("output", "out")]:
            f = run / "corpus" / (key + "." + ext)
            require(
                digest(f) == desc[role + "_sha256"] and f.stat().st_size == desc[role + "_bytes"],
                "corpus " + key,
            )
    controls = set(bench.LEVELS) | ({"O3.scoped"} if spec.get("isa") == "scalar" else set())
    require(set(selected["controls"]) == set(reh["checks"]) == controls, "missing compiler level")
    for label in controls:
        v = build["seconds"][label]
        require(
            len(v) == 5
            and all(t > 0 for t in v)
            and statistics.median(v) == build["median_seconds"][label],
            "clean build measurements",
        )
        checks = reh["checks"][label]
        require(checks["status"] == "passed", "compiler correctness")
        for phase in ("ordinary", "audit", "witness", "memory"):
            row = checks["gates"][phase]
            require(
                row["passed"]
                and not row["returncode"]
                and row["stdout_sha256"] == corpus["streams"][phase]["output_sha256"]
                and row["stderr_bytes"] == 0,
                "compiler output mismatch",
            )
        mem = run / "rehearsal/checks" / label / "memcheck"
        require(
            audit.memcheck_report(mem / "check.xml") == []
            and native.load(mem / "result.json") == checks["gates"]["memcheck"],
            "compiler Memcheck",
        )
        tr = run / "rehearsal/checks" / label / "callgrind/profile.callgrind"
        require(
            digest(tr) == checks["gates"]["coverage"]["profile_sha256"] and audit.trace_points(tr),
            "compiler coverage",
        )
    evidence.verify_mutation(work, run)
    require(
        reh["host"] == selected["host"]
        and native.load(run / "topology.json")["isolated"]
        and reh["host"] == native.load(run / "comparison/host.json"),
        "host or CPU topology",
    )
    for phase in bench.SEEDS:
        aa = evidence.phase(run, phase, reh, corpus, True, "rehearsal")["scores"]["A"]["B"]["ci95"]
        require(
            aa == precision["intervals"][phase] and 1 / 1.02 <= aa[0] <= aa[1] <= 1.02,
            "A/A precision",
        )
        evidence.phase(run, phase, selected, corpus, True, "compiler-only")
    for stage in ("control-audit", "candidate-audit"):
        folder = run / stage
        if (
            stage == "candidate-audit"
            and limited(run)
            and not (folder / "native-summary.json").is_file()
        ):
            continue
        require((folder / "native-summary.json").is_file(), "missing native stage " + stage)
        native_obs = native.load(folder / "native-summary.json")
        env = {
            **os.environ,
            "BENCH_ARMS": ",".join(native_obs["arms"]),
            "BENCH_AUDIT_ROOT": str(folder),
            "PYTHONDONTWRITEBYTECODE": "1",
        }
        subprocess.run(
            [sys.executable, "-B", ROOT / "validation/verify_native.py", run, name],
            env=env,
            check=True,
        )
    if name in ("musl-scalbn", "mini-gmp-addmul", "croaring-search", "webp-green"):
        f = run / "control-audit"
        obs = native.load(f / "false-postcondition.json")
        if name == "musl-scalbn":
            require(
                obs["elf_sha256"] == digest(f / "scale-control")
                and all(
                    obs["claim"][s] == "unsat" and obs["control"][s] == "sat"
                    for s in ("z3", "cvc5")
                ),
                "normal-scaling checker control",
            )
            hashes = [obs[k]["sha256"] for k in ("claim", "control")]
        else:
            require(
                obs["elf_sha256"] == digest(run / "build/O3") and obs["answer"] == "sat",
                "false postcondition was not detected",
            )
            hashes = [obs["smt_sha256"]]
        for h in hashes:
            require(
                hashlib.sha256(gzip.decompress((f / (h + ".smt2.gz")).read_bytes())).hexdigest()
                == h,
                "SMT input hash",
            )
    evidence.validate(work, run, True)
    if (run / "traces/summary.json").is_file() or not (limited(run) or
            (behavioral and diagnostic_failure(run, "changed-instruction traces").is_file())):
        verify_traces(run, name, native.load(run / "comparison/assessment.json"))
    for arm in bench.prompts.slots(run):
        verify_provider(run, arm, spec)
    if (run / "candidate-audit/proof-outcomes.json").is_file() or not (limited(run) or
            (behavioral and diagnostic_failure(run, "registered proofs").is_file())):
        subprocess.run(
            [
                sys.executable,
                "-B",
                ROOT / "validation/verify_proofs.py",
                run / "candidate-audit",
                name,
            ],
            check=True,
        )
