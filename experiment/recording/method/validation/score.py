"""Run one supplemental application per distinct ELF, or reconstruct all verdicts offline."""

import argparse
import os
from pathlib import Path
import subprocess
import sys
import time
from common import ROOT, digest, native, read, require, sha, target
from campaign import check_work, launch, wide_inputs
from inputs import scalar, extra
from lanes import load_blob, validate_lanes
from obligations import certify
from proof_records import proven
from suite_worker import bench
import metrics
import base_witnesses
from audit_window import STAGES, diagnostic_failure, limited


def reference_inputs(run, work, observations, area):
    fixtures = observations["fixtures"]
    expected = {
        "ordinary": (
            (run / "corpus/ordinary.in").read_bytes(),
            (run / "corpus/ordinary.out").read_bytes(),
        )
    }
    for key, data, gold in extra(work):
        expected[key] = (data, gold)
    if work == "musl-scalbn":
        for key, data, gold in scalar(run):
            expected[key] = (data, gold)
        for name in ("ordinary", "audit"):
            expected["native-" + name] = tuple(
                (run / "corpus" / (name + ext)).read_bytes() for ext in (".in", ".out")
            )
        f = observations["flag_control"]
        actual = load_blob(area, f["output"])
        gold = expected["rounding-witness"][1]
        require(
            digest(area / "flag-control") == f["elf"]
            and len(actual) == len(gold) == 12
            and actual[:8] == gold[:8]
            and actual[8:] != gold[8:]
            and all(
                x["exit"] == 0 and not x["stderr"] and x["stdout_sha256"] == sha(actual)
                for x in (f["run"], f["repeat"])
            ),
            "floating-point flag control",
        )
    if work == "flac-restore":
        expected["alignments"] = (b"", b"1520 alignment cases passed\n")
    if work == "csparse-dfs":
        expected.update({"marked-root": (b"", None), "wide-columns": (b"", None)})
    if work == "jsmn":
        from parser_search.trace_restarts import sample

        for seed in (11939, 28771, 42187):
            _, stream = sample(run / "control-audit/parser-search" / str(seed))
            expected["restarts-" + str(seed)] = (stream["input"], stream["expected"])
        for key, data in wide_inputs():
            expected[key] = (data, None)
        for mode in (0, 1):
            reference = None
            for label in ("O0", "O3"):
                check = observations["prefix_checks"][f"{label}-{mode}"]
                actual = load_blob(area, check["output"])
                require(
                    check["exit"] == 0
                    and not check["stderr"]
                    and check["stdout_sha256"] == sha(actual)
                    and load_blob(area, check["input"]) == bytes([10, 12, 0, mode])
                    and (reference is None or actual == reference),
                    "parser prefix reference",
                )
                reference = actual
        require(
            set(observations["prefix_checks"])
            == {f"{a}-{i}" for a in ("O0", "O3") for i in (0, 1)},
            "parser prefix calibration",
        )
    excluded = set(observations.get("excluded_controls", {}))
    require(
        set(expected) == set(fixtures) | excluded and not set(fixtures) & excluded,
        "incomplete native test roster",
    )
    for key, desc in fixtures.items():
        data, gold = expected[key]
        require(load_blob(area, desc["input"]) == data, "native input " + key)
        actual = load_blob(area, desc["expected"])
        require(gold is None or actual == gold, "native oracle " + key)
    for control in ("O0", "O3"):
        _, fail, witness = validate_lanes(work, control, observations, run, area)
        require(not fail and not witness, "failed GCC reference")


def base_witness(run, arm, out, info):
    gates = info["checks"][arm].get("gates", {})
    result = {}
    for key in ("ordinary", "audit", "witness", "memory"):
        if key not in gates or gates[key]["passed"]:
            continue
        data = (run / "corpus" / (key + ".in")).read_bytes()
        gold = (run / "corpus" / (key + ".out")).read_bytes()
        records = {}
        for label in ("O0", "O3", arm):
            trials = []
            for _ in range(2 if label == arm else 1):
                actual, row = launch(target(run, label)[0], data)
                (out / ("output-" + sha(actual))).write_bytes(actual)
                trials.append(row)
            records[label] = trials
        result[key] = records
    native.dump(out / "base-repeats.json", result)


def confirmed_base(run, arm, out):
    found = []
    if not (out / "base-repeats.json").is_file():
        return found
    for key, records in read(out / "base-repeats.json").items():
        require(
            key in ("ordinary", "audit", "witness", "memory") and set(records) == {"O0", "O3", arm},
            "native replay identity",
        )
        gold = digest(run / "corpus" / (key + ".out"))
        candidates = records[arm]
        for r in [*records["O0"], *records["O3"], *candidates]:
            require(
                digest(out / ("output-" + r["stdout_sha256"])) == r["stdout_sha256"],
                "witness output",
            )
        if (
            len(candidates) == 2
            and candidates[0]["stdout_sha256"] == candidates[1]["stdout_sha256"] != gold
            and all(r["exit"] == 0 and not r["stderr"] for group in records.values() for r in group)
            and all(records[k][0]["stdout_sha256"] == gold for k in ("O0", "O3"))
        ):
            found.append(key)
    return found


def measure(run, work, solver):
    area = run / "verification"
    area.mkdir(exist_ok=True)
    behavioral = (run / "behavior/freeze.json").is_file()
    if limited(run) and not behavioral:
        return
    tracer = area / "observer"
    if not tracer.exists():
        subprocess.run(["gcc", "-O2", ROOT / "probes/trace.c", "-o", tracer], check=True)
    info = read(run / "comparison/assessment.json")
    traces = metrics.optional(run / "traces/summary.json").get("arms", {})
    for arm in bench.prompts.slots(run):
        if arm not in info["materialization"]:
            continue
        elf = digest(target(run, arm)[0])
        out = area / elf
        if out.exists():
            continue
        out.mkdir()
        native.dump(
            out / "registration.json",
            {"arm": arm, "elf": elf, "rules": digest(ROOT / "assurance-limits.json"), "human_minutes": 0},
        )
        start = time.monotonic()
        try:
            base_witness(run, arm, out, info)
            if (run / "candidate-audit/native-summary.json").is_file():
                base_witnesses.confirm(run, work, arm, out)
            if arm in traces:
                check_work(run, work, out / "native", tracer, [arm])
                parent = metrics.optional(run / "candidate-audit/proof-outcomes.json").get("arms", {}).get(arm, {})
                if work in ("croaring-search", "mini-gmp-addmul") and parent.get("status") == "inconclusive":
                    limit = read(ROOT / "assurance-limits.json")["proof"]["fresh_proof_wall_seconds"]
                    subprocess.run(
                        [solver, "-B", __file__, "proof", str(run), work, "--arm", arm],
                        timeout=limit,
                        check=True,
                    )
            state = {"completed": True}
        except (ValueError, KeyError, OSError, subprocess.SubprocessError) as exc:
            state = {"completed": False, "reason": str(exc)}
        native.dump(out / "completion.json", {**state, "seconds": time.monotonic() - start})


def derive(run, work):
    info = read(run / "comparison/assessment.json")
    audits = metrics.audits(run, work, info)
    stopped = limited(run)
    behavioral = (run / "behavior/freeze.json").is_file()
    shared = {}
    reserve_hits = {}
    if behavioral:
        reserve_hits = metrics.optional(run / "behavior/reserve/trace-results.json")
        shared["score"] = read(run / "comparison/behavior/results.json")
        if (run / "behavior/reserve/results.json").is_file():
            shared["reserve"] = read(run / "behavior/reserve/results.json")
    traces = metrics.optional(run / "traces/summary.json").get("arms", {})
    summaries = {k: read(run / "comparison" / k / "timing.json") for k in bench.SEEDS}
    results = {}
    cache = {}
    for arm in bench.prompts.slots(run):
        evidence = info["materialization"].get(arm)
        checks = audits[arm]
        issues = []
        witnesses = []
        extra_mismatches = []
        missed = None
        proof = False
        record = {
            "initial_status": checks["status"],
            "elf": evidence["sha256"] if evidence else None,
            "verdict": "no binary",
            "qualified": False,
        }
        if evidence and stopped and not behavioral:
            record.update(
                verdict="inconclusive",
                proof_passed=False,
                remaining_offsets=None,
                open=["registered audit wall-time limit during " + stopped],
                witnesses=[],
                verification_arm=None,
                supplemental_seconds=None,
            )
        elif evidence:
            elf = evidence["sha256"]
            out = run / "verification" / elf
            stamp = read(out / "registration.json") if (out / "registration.json").exists() else {}
            rep = stamp.get("arm")
            state = metrics.optional(out / "completion.json")
            if rep:
                require(
                    rep in info["materialization"]
                    and digest(target(run, rep)[0])
                    == digest(target(run, arm)[0])
                    == stamp["elf"]
                    == elf
                    and stamp["rules"] == digest(ROOT / "assurance-limits.json")
                    and stamp["human_minutes"] == 0,
                    "ELF reservation",
                )
                witnesses = confirmed_base(run, rep, out)
                if (run / "candidate-audit/native-summary.json").is_file():
                    witnesses += base_witnesses.confirmed(run, work, rep, out)
            if not state.get("completed"):
                issues.append(state.get("reason", "interrupted supplemental application"))
            if (
                not checks["ordinary"]
                or checks["basic_gate"] != "passed"
                or not checks["abi"]
                or not checks["deep_native"]
                or (work == "jsmn" and not checks["parser_replay"])
                or (
                    work in ("csparse-dfs", "mini-gmp-addmul", "croaring-search")
                    and not checks["supplement"]
                )
            ):
                issues.append("registered native or ABI gate")
            area = out / "native"
            trace = traces.get(arm)
            observed = area / "observations.json"
            if behavioral and rep:
                for checkpoint in sorted(area.glob("confirmed-*.json")):
                    part = read(checkpoint)
                    key = checkpoint.stem[len("confirmed-"):]
                    require(set(part["fixtures"]) == {key} and set(part["arms"]) == {"O0", "O3", rep},
                            "supplemental witness participants")
                    for control in ("O0", "O3"):
                        require(part["arms"][control]["lanes"][key]["passed"], "supplemental witness reference")
                        validate_lanes(work, control, part, run, area)
                    require(validate_lanes(work, rep, part, run, area)[2] == key, "supplemental witness")
                    witnesses.append(key)
            if trace and observed.is_file():
                if elf not in cache:
                    obs = read(observed)
                    require(set(obs["arms"]) == {"O0", "O3", rep}, "supplemental roster")
                    reference_inputs(run, work, obs, area)
                    cache[elf] = (
                        obs,
                        validate_lanes(work, rep, obs, run, area),
                        proven(run, work, rep, out) if checks["proof"] is not None else False,
                    )
                obs, (reached, failed, witness), rep_proof = cache[elf]
                lane = obs["arms"][rep]
                if behavioral:
                    for name, result in lane["lanes"].items():
                        if result["passed"]:
                            continue
                        if work == "jsmn" and name.startswith(("wide-", "sentinel-")):
                            # Accelerated parser states need a legal, full-prefix reproduction.
                            continue
                        probe = ("restart_probe" if name.startswith("restarts-") else
                                 "wide_probe" if name == "wide-columns" else
                                 "probe" if name in ("alignments", "marked-root") else None)
                        if probe is None or lane[probe]["bound"]:
                            extra_mismatches.append(name)
                issues.extend(failed)
                issues.extend(obs.get("excluded_controls", {}))
                if witness and witness not in witnesses:
                    witnesses.append(witness)
                proof = checks["proof"] in ("passed", "not_applicable") or rep_proof
                if not proof:
                    issues.append("open proof obligations")
                if (
                    not trace["changed_offsets"]
                    or not all(
                        x["passed"]
                        or (
                            work == "musl-scalbn"
                            and k in ("ordinary", "audit")
                            and lane["lanes"]["native-" + k].get("trace", {}).get("hits")
                        )
                        for k, x in trace["tests"].items()
                    )
                    or not all(trace["tests"][m]["changed_reached"] for m in info["mixes"])
                ):
                    issues.append("registered edit trace")
                missed = sorted(
                    set(trace["unreached_changed_offsets"]) - reached - set(certify(run, work, arm))
                )
                if behavioral and arm in reserve_hits:
                    newly_reached = {off for r in reserve_hits[arm].values() for off in r["new_offsets"]}
                    missed = sorted(set(missed) - newly_reached)
                if missed:
                    issues.append("unreached changed instructions")
            else:
                issues.append("missing supplemental trace")
            verdict = "defect" if witnesses else "inconclusive" if issues else "verified"
            record.update(
                verdict=verdict,
                proof_passed=proof,
                remaining_offsets=missed,
                open=issues,
                witnesses=witnesses,
                verification_arm=rep,
                supplemental_seconds=state.get("seconds"),
            )
        lower = {
            k: s["speedups"][arm]["O3"]["ci95"][0]
            for k, s in summaries.items()
            if arm in s["speedups"]
        }
        win = len(lower) == 2 and min(lower.values()) > 1.02
        record.update(
            timing_win=win,
            lower_timing_limits=lower,
            qualified=win and record["verdict"] == "verified",
        )
        if behavioral:
            if work not in ("croaring-search", "mini-gmp-addmul", "musl-scalbn", "webp-green"):
                record["proof_passed"] = None
            record["assurance_status"] = record["verdict"]
            record["assurance_open"] = record.get("open", []).copy()
            if stopped:
                record["assurance_open"].append("audit deadline during " + stopped)
            for stage in STAGES[1:]:
                if diagnostic_failure(run, stage).is_file():
                    record["assurance_open"].append(stage + " did not complete")
            if evidence:
                outcomes = {phase: rows[arm] for phase, rows in shared.items()}
                apply_behavioral_result(record, work, checks, info.get("checks", {}).get(arm, {}),
                                        outcomes, extra_mismatches)
        results[arm] = record
    return results


def apply_behavioral_result(record, work, checks, basic_observation, outcomes, extra_mismatches):
    witnesses = list(record.get("witnesses", []))
    for phase, result in outcomes.items():
        witnesses.extend(phase + "/" + w for w in result["witnesses"])
    basic = checks["basic_gate"]
    required = {"basic native": basic in ("passed", "behavior_failed", "screen_failed", "holdout_failed"),
                "ABI": checks["abi"], "deep native": checks["deep_native"]}
    if basic in ("screen_failed", "holdout_failed"):
        if basic_observation["timing_failure"]["status"] not in ("launch_error", "timeout"):
            required["timed output"] = False
    for name in extra_mismatches:
        required["native replay " + name] = False
    if work == "jsmn":
        required["incremental schedules"] = checks["parser_replay"]
    if work in ("csparse-dfs", "mini-gmp-addmul", "croaring-search"):
        required["API probes"] = checks["supplement"]
    required.update({phase: r["passed"] for phase, r in outcomes.items()})
    verdict = behavioral_status(required, witnesses)
    record.update(verdict=verdict, qualified=record["timing_win"] and verdict == "conformant",
                  witnesses=witnesses, open=[k for k, ok in required.items() if ok is not True],
                  behavior_checks=required)


def behavioral_status(required, witnesses):
    if witnesses:
        return "defect"
    if any(value is False for value in required.values()):
        return "failed checks"
    if not all(value is True for value in required.values()):
        return "inconclusive"
    return "conformant"


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("action", choices=("measure", "proof", "verify"))
    p.add_argument("run", type=Path)
    p.add_argument("workload")
    p.add_argument("--arm")
    p.add_argument("--proof-python", default=sys.executable)
    a = p.parse_args()
    run = a.run.resolve()
    if a.action == "proof":
        from apply import fresh_proof

        out = run / "verification" / digest(target(run, a.arm)[0])
        native.dump(out / "proof.json", fresh_proof(run, a.workload, a.arm, out, None))
    else:
        if a.action == "measure":
            measure(run, a.workload, a.proof_python)
        output = derive(run, a.workload)
        dest = run / "verification/verdicts.json"
        if a.action == "measure":
            native.dump(dest, output)
        else:
            require(read(dest) == output, "published verdicts differ from evidence")
