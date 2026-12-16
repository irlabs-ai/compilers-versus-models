"""Package one workload at a time and render one report from the whole registered matrix."""

from collections import Counter
from contextlib import contextmanager
import csv
from datetime import datetime
import gzip
import hashlib
import io
import json
import math
import os
from pathlib import Path
import shutil
import statistics
import subprocess
import sys
import tarfile
import tempfile
from archive import ROOT, digest, require, unpack
from identity import rules, check_fixtures
from recorded_method import BLOG_RULES, DRESS_RULES, behavioral_rules, check_independent_replay, registration
from lab_prepare import clean_env
from measurements import collect, DISPLAY, binomial_interval
from provider import verify_chains
from rehearsal import fixture_answer
from suite_worker import WORKLOADS, bench, native

PART_BYTES = 40 * 1024**2


def normalized(value):
    if isinstance(value, dict):
        return {k: normalized(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [normalized(v) for v in value]
    if isinstance(value, float):
        return float(format(value, ".11g"))
    return value


def table(path, rows):
    fields = list(dict.fromkeys(k for row in rows for k in row))
    with path.open("w", newline="") as f:
        out = csv.DictWriter(f, fields, lineterminator="\n")
        out.writeheader()
        for row in rows:
            out.writerow(
                {
                    k: json.dumps(v, sort_keys=True, separators=(",", ":"))
                    if isinstance(v, (dict, list))
                    else v
                    for k, v in row.items()
                }
            )


def control_record(run):
    area = run / "induction-controls"
    data = native.load(area / "results.json")
    require(set(data) == {"correct", "wrong"}, "induction controls")
    for key, r in data.items():
        positive = key == "correct"
        h = hashlib.sha256(bytes.fromhex(r["actual"])).hexdigest()
        require(
            digest(area / key / "scan") == r["elf"] == r["proof"]["elf_sha256"]
            and (r["actual"] == r["expected"]) == positive
            and r["proof"]["source"] == "inferred scan invariant"
            and (r["proof"]["status"] == "passed") == positive
            and all(
                x["exit"] == 0 and not x["stderr"] and x["stdout_sha256"] == h
                for x in (r["run"], r["repeat"])
            ),
            "induction control result",
        )


def records(run, work, mode, signature, validate=True):
    behavioral = behavioral_rules(signature)
    if validate:
        from baseline_checks import verify_core

        verify_core(run, work, signature)
        subprocess.run(
            [sys.executable, "-B", ROOT / "validation/score.py", "verify", run, work],
            env=clean_env(),
            check=True,
        )
    if work == "croaring-search":
        control_record(run)
    chains = verify_chains(run, work, mode, signature)
    verdicts = native.load(run / "verification/verdicts.json")
    rows = []
    families = []
    ranges = {}
    meta = collect(run, work, rows, ranges, families)
    reserve_traces = {}
    if behavioral:
        shared = [native.load(run / "comparison/behavior/results.json")]
        if (run / "behavior/reserve/results.json").is_file():
            shared.append(native.load(run / "behavior/reserve/results.json"))
        for row in rows:
            arm = row["variant"]
            if arm in shared[0]:
                seconds = sum(s[arm]["seconds"] for s in shared)
                row["verification_components"]["behavior"] = seconds
                if row["verification_observed_s"] is not None:
                    row["verification_observed_s"] += seconds
        meta["behavior_seeds"] = native.load(run / "behavior/freeze.json")["seeds"]
        meta["behavior_reserve_used"] = len(shared) == 2
        if work == "bzip2" and meta["behavior_reserve_used"]:
            reserve_traces = native.load(run / "behavior/reserve/trace-results.json")
    attempts = []
    fixtures = {}
    if mode == "rehearse":
        check_fixtures([work])
        fixtures = native.load(ROOT / "fixtures" / (work + ".json"))
    for row in rows:
        arm = row["variant"]
        if arm not in chains:
            continue
        verdict = verdicts[arm]
        require(
            verdict["elf"] == row["elf_sha256"] and verdict["timing_win"] == row["timing_win"],
            "verdict/timing identity",
        )
        row["initial_coverage_complete"] = row.pop("coverage_complete")
        row["initial_proof"] = row.pop("proof")
        row["initial_status"] = verdict["initial_status"]
        row["status"] = verdict["verdict"]
        row["qualified"] = verdict["qualified"]
        row["verification_open"] = verdict.get("open", [])
        row["witnesses"] = verdict.get("witnesses", [])
        row["remaining_offsets"] = verdict.get("remaining_offsets")
        row["proof_passed"] = verdict.get("proof_passed")
        row["supplemental_verification_s"] = verdict.get("supplemental_seconds")
        if behavioral:
            row["behavior_checks"] = verdict.get("behavior_checks", {})
            row["assurance_status"] = verdict["assurance_status"]
            row["assurance_open"] = verdict["assurance_open"]
            if arm in reserve_traces:
                row["reserve_trace_new_offsets"] = {
                    r["input_sha256"]: r["new_offsets"] for r in reserve_traces[arm].values() if r["new_offsets"]
                }
        kind = bench.prompts.condition(arm)
        if kind:
            row["condition"] = kind
        row["attempts"] = len(chains[arm])
        row["real_posts"] = row["attempts"] if mode == "fresh" else 0
        for k in (
            "break_even_invocations",
            "break_even_measured_verification",
            "seconds_saved_per_invocation",
        ):
            row.pop(k, None)
        for i, attempt in enumerate(chains[arm], 1):
            slot = run / "attempts" / arm / f"{i:02}"
            receipt = native.load(slot / "receipt.json")
            if fixtures:
                raw = native.load(slot / "response.json")
                f = fixtures[bench.prompts.fixture_slot(arm)][i - 1]
                require(
                    raw["fixture_sha256"] == f["raw_response_sha256"]
                    and raw["id"].startswith("resp_fixture_")
                    and receipt["project_requested"] == "rehearsal"
                    and raw["usage"] is None,
                    "simulated response provenance",
                )
                require(
                    (slot / "response.txt").read_text() == fixture_answer(work, arm, f)
                    if "answer" in f
                    else attempt["capacity_failure"] == "terminal empty capacity failure",
                    "rehearsal answer bytes",
                )
                require(len(fixtures[bench.prompts.fixture_slot(arm)]) == len(chains[arm]), "rehearsal attempt count")
            else:
                require(
                    not (receipt.get("response_id") or "").startswith("resp_fixture_")
                    and receipt["project_requested"] != "rehearsal",
                    "simulated receipt in live campaign",
                )
            attempts.append(
                {
                    "workload": work,
                    "draw": arm,
                    "attempt": i,
                    "selected": i == len(chains[arm]),
                    "mode": mode,
                    **attempt,
                }
            )
        if mode == "rehearse":
            for k in (
                "production_s",
                "marginal_s",
                "attempt_total_s",
                "request_seconds",
                "input_tokens",
                "output_tokens",
                "cached_input_tokens",
                "reasoning_tokens",
            ):
                row[k] = None
        else:
            first = native.load(run / "attempts" / arm / "01/receipt.json")
            last = native.load(run / arm / "receipt.json")
            span = (
                datetime.fromisoformat(last["ended_utc"])
                - datetime.fromisoformat(first["started_utc"])
            ).total_seconds()
            require(span >= 0, "negative provider interval")
            row["request_seconds"] = span
            row["marginal_s"] = (
                row["listing_s"] + row["prepare_s"] + span + (row["assemble_link_strip_s"] or 0)
            )
            row["attempt_total_s"] = row["o0_build_s"] + row["marginal_s"]
            if kind == "production":
                row["o3_build_s"] = native.load(run / "build/manifest.json")["median_seconds"]["O3"]
                row["attempt_total_s"] += row["o3_build_s"]
            row["production_s"] = row["attempt_total_s"] if verdict["elf"] else None
            for field, key in (
                ("input_tokens", "input_tokens"),
                ("output_tokens", "output_tokens"),
            ):
                uses = [r.get("usage") for r in chains[arm]]
                row[field] = (
                    sum(u[key] for u in uses)
                    if all(u and u.get(key) is not None for u in uses)
                    else None
                )
            if verdict["verdict"] in ("verified", "conformant") and row.get("held_ms"):
                times = native.load(run / "comparison/holdout/timing.json")["median_ms"]
                saving = statistics.mean(times["O3"][m] - times[arm][m] for m in times["O3"]) / 1000
                row["seconds_saved_per_invocation"] = saving
                if saving > 0:
                    delta = (
                        row["production_s"]
                        - native.load(run / "build/manifest.json")["median_seconds"]["O3"]
                    )
                    row["break_even_invocations"] = max(0, math.ceil(delta / saving))
                    other = next(r for r in rows if r["variant"] == "O3")
                    cost = row.get("verification_observed_s")
                    baseline = other.get("verification_observed_s")
                    if None not in (cost, baseline, row["supplemental_verification_s"]):
                        row["break_even_measured_verification"] = max(
                            0,
                            math.ceil(
                                (delta + cost + row["supplemental_verification_s"] - baseline)
                                / saving
                            ),
                        )
    return normalized(
        dict(
            workload=work,
            metadata=meta,
            arms=rows,
            families=families,
            ranges=ranges[work],
            attempts=attempts,
        )
    )


def pack(run, out):
    chunks = []
    with tempfile.TemporaryFile() as stream:
        with (
            gzip.GzipFile(fileobj=stream, mode="wb", compresslevel=3, mtime=0) as gz,
            tarfile.open(fileobj=gz, mode="w|", dereference=True) as tar,
        ):
            for file in sorted(run.rglob("*")):
                if file.name.startswith(".") or file.name.endswith(".lock") or not file.is_file():
                    continue
                require(not file.is_symlink(), "unexpected symlink in evidence")
                tar.add(file, arcname=str(Path(run.name) / file.relative_to(run)), recursive=False)
        stream.seek(0)
        while True:
            block = stream.read(PART_BYTES)
            if not block:
                break
            filename = f"evidence-{len(chunks) + 1:03}.part"
            (out / filename).write_bytes(block)
            chunks.append(
                {"file": filename, "bytes": len(block), "sha256": hashlib.sha256(block).hexdigest()}
            )
    return chunks


@contextmanager
def extract(folder):
    m = native.load(folder / "manifest.json")
    name = m["workload"]
    require(name == folder.name and name in WORKLOADS, "packet identity or source revision")
    registration(folder.parent.parent, m["mode"], m["rules_sha256"])
    require(
        m["parts"]
        and [c["file"] for c in m["parts"]]
        == [f"evidence-{i:03}.part" for i in range(1, len(m["parts"]) + 1)],
        "packet part order",
    )
    require(
        {f.name for f in folder.iterdir()}
        == {"manifest.json", "records.json", *(p["file"] for p in m["parts"])}
        and digest(folder / "records.json") == m["records_sha256"],
        "packet inventory",
    )
    with tempfile.TemporaryDirectory() as temp:
        target = Path(temp)
        archive = target / "packet.tgz"
        with archive.open("wb") as out:
            for part in m["parts"]:
                path = folder / part["file"]
                require(
                    path.stat().st_size == part["bytes"] and digest(path) == part["sha256"],
                    "packet digest " + path.name,
                )
                with path.open("rb") as f:
                    shutil.copyfileobj(f, out)
        unpack(archive, target, name)
        yield target / name, m


def publish_work(base, report, name, config):
    dest = report / "evidence" / name
    dest.parent.mkdir(parents=True, exist_ok=True)
    if dest.exists():
        m = native.load(dest / "manifest.json")
        require(
            all(m[k] == config[k] for k in ("id", "mode", "rules_sha256")),
            "existing report belongs to another campaign",
        )
        require(
            digest(dest / "records.json") == m["records_sha256"]
            and native.load(dest / "records.json") == records(base / name, name, config["mode"], config["rules_sha256"]),
            "existing report differs from this run's native or provider evidence",
        )
        return
    with tempfile.TemporaryDirectory(dir=dest.parent) as tmp:
        area = Path(tmp) / name
        area.mkdir()
        run = base / name
        data = records(run, name, config["mode"], config["rules_sha256"])
        native.dump(area / "records.json", data)
        manifest = {k: config[k] for k in ("id", "mode", "rules_sha256", "cpu")}
        manifest.update(
            workload=name, records_sha256=digest(area / "records.json"), parts=pack(run, area)
        )
        native.dump(area / "manifest.json", manifest)
        area.rename(dest)


def draw_table(rows):
    lines = [
        "# Results for every logical draw",
        "",
        "Ratios are GCC `-O3` process time divided by candidate process time. Each interval is the paired 95% interval for that implementation.",
        "",
        "| Workload | Draw | Attempts | Verdict | Screen ratio [95%] | Holdout ratio [95%] | Qualified |",
        "| --- | --- | ---: | --- | --- | --- | --- |",
    ]

    def interval(row, phase):
        if row.get(phase + "_vs_O3") is None:
            return "—"
        return f"{row[phase + '_vs_O3']:.2f} [{row[phase + '_lo95_vs_O3']:.2f}, {row[phase + '_hi95_vs_O3']:.2f}]"

    for row in rows:
        lines.append(
            f"| {DISPLAY[row['workload']]} | {row['variant']} | {row['attempts']} | {row['status']} | {interval(row, 'screen')} | {interval(row, 'holdout')} | {'yes' if row['qualified'] else 'no'} |"
        )
    lines += [
        "",
        "[ELF identities, offsets, proof outcomes and diagnostics](draws.csv) · [Report](RESULTS.md)",
    ]
    return "\n".join(lines) + "\n"


def assemble(report, names=WORKLOADS, output=None, render_figure=True):
    output = output or report
    output.mkdir(parents=True, exist_ok=True)
    signatures = set()
    meta = []
    arms = []
    families = []
    attempts = []
    ranges = {}
    packets = {}
    modes = set()
    ids = set()
    seen = set()
    responses = set()
    for name in names:
        folder = report / "evidence" / name
        m = native.load(folder / "manifest.json")
        signatures.add(m["rules_sha256"])
        require(
            m["workload"] == name and digest(folder / "records.json") == m["records_sha256"],
            "shard identity",
        )
        modes.add(m["mode"])
        ids.add(m["id"])
        packets[name] = digest(folder / "manifest.json")
        d = native.load(folder / "records.json")
        require(d["workload"] == name, "swapped workload")
        arms.extend(d["arms"])
        families.extend(d["families"])
        meta.append(d["metadata"])
        ranges[name] = d["ranges"]
        for a in d["attempts"]:
            require(a["client_id"] not in seen, "duplicate client request")
            seen.add(a["client_id"])
            rid = a["response_id"]
            require(not rid or rid not in responses, "duplicate provider response")
            responses.add(rid)
            attempts.append(a)
    require(
        len(signatures) == len(ids) == len(modes) == 1 and modes <= {"fresh", "rehearse"},
        "mixed campaign",
    )
    mode = modes.pop()
    cid = ids.pop()
    sig = signatures.pop()
    behavioral = behavioral_rules(sig)
    pass_label = "conformant" if behavioral else "verified"
    original = registration(report, mode, sig)
    independent_replays = {}
    paired = sig == rules()
    roster = bench.prompts.SLOTS if paired else bench.prompts.HISTORICAL
    draws = [r for r in arms if r["variant"] in roster]
    require(len(draws) == len(roster) * len(names) and
            all({r["variant"] for r in draws if r["workload"] == w} == set(roster) for w in names),
            "logical slot count")
    if mode == "rehearse":
        check_fixtures(names)
        provenance = {name: native.load(ROOT / "fixtures" / (name + ".json")) for name in names}
        for entry in attempts:
            chain = provenance[entry["workload"]][bench.prompts.fixture_slot(entry["draw"])]
            index = entry["attempt"] - 1
            entry["source"] = (
                "historical supplemental draw" if index else "historical primary attempt"
            )
            entry["source_response_sha256"] = chain[index]["raw_response_sha256"]
        for row in draws:
            chain = provenance[row["workload"]][bench.prompts.fixture_slot(row["variant"])]
            row["answer_source"] = (
                "historical supplemental draw" if len(chain) > 1 else "historical primary draw"
            )
            row["source_response_sha256"] = chain[-1]["raw_response_sha256"]
    for file, rows in [
        ("draws", draws),
        ("arms", arms),
        ("families", families),
        ("attempts", attempts),
    ]:
        table(output / (file + ".csv"), rows)
    native.dump(output / "footprints.json", ranges)
    cells = []
    for name in names:
        for model in ("sol", "terra"):
            for kind in bench.prompts.CONDITIONS if paired else (None,):
                rows = [
                    r for r in draws if r["workload"] == name and r["variant"].startswith(model + "-") and bench.prompts.condition(r["variant"]) == kind
                ]
                n = len(rows)
                require(n == 3, "incomplete replication cell")
                wins = sum(r["qualified"] for r in rows)
                ci = binomial_interval(wins, n)
                cells.append(
                    dict(
                        workload=name,
                        model=model,
                        slots=n,
                        attempts=sum(r["attempts"] for r in rows),
                        binaries=sum(bool(r["elf_sha256"]) for r in rows),
                        distinct=len({r["elf_sha256"] for r in rows if r["elf_sha256"]}),
                        ordinary=sum(bool(r["ordinary"]) for r in rows),
                        **{pass_label: sum(r["status"] == pass_label for r in rows)},
                        defects=sum(r["status"] == "defect" for r in rows),
                        inconclusive=sum(r["status"] == "inconclusive" for r in rows),
                        qualified=wins,
                        lo95=ci[0],
                        hi95=ci[1],
                    )
                )
                if kind:
                    cells[-1]["condition"] = kind
                if behavioral:
                    cells[-1]["failed_checks"] = sum(r["status"] == "failed checks" for r in rows)
                    cells[-1]["no_binary"] = sum(r["status"] == "no binary" for r in rows)
    table(output / "cells.csv", cells)
    counts = Counter(r["status"] for r in draws)
    n = len(draws)
    binaries = sum(bool(r["elf_sha256"]) for r in draws)
    wins = sum(r["qualified"] for r in draws)
    timing_wins = sum(bool(r.get("timing_win")) for r in draws)
    posts = len(attempts) if mode == "fresh" else 0
    replacements = len(attempts) - n
    full = len(names) == len(WORKLOADS)
    speed_summary = (
        f"{timing_wins} cleared the GCC `-O3` speed threshold in both phases. "
        f"{wins} passed verification and qualified as speedups."
    )
    replacement_label = "replacement" if replacements == 1 else "replacements"
    if sig == DRESS_RULES:
        # The offline verifier also reproduces the earlier rehearsal's archived Markdown.
        speed_summary = f"{wins} cleared the GCC `-O3` speed threshold in both phases."
        replacement_label = "replacements"
    headline = (f"This {'full comparison' if full else 'workload shard'} covered {n} planned draws. "
                f"{binaries} produced binaries, {counts['verified']} verified, {counts['defect']} had confirmed defects, "
                f"and {counts['inconclusive']} remained inconclusive. {speed_summary}")
    if behavioral:
        headline = (f"Of {n} planned draws, {counts['conformant']} passed the prespecified behavioral tests "
                    f"and {wins} also beat GCC `-O3` in both timing phases. "
                    f"{counts['defect']} had a confirmed discrepancy, {counts['failed checks']} failed checks "
                    f"without a confirmed witness, {counts['inconclusive']} had incomplete primary evidence, "
                    f"and {counts['no binary']} produced no binary.")
    text = [
        f"# Big Experiment · {cid}",
        "",
        (
            "Fresh provider campaign."
            if mode == "fresh"
            else "**Archived-answer rehearsal.** The provider transport used recorded answer text and synthetic receipts. Model production latency and token cost are unavailable."
        ),
        "",
        headline,
        "",
        f"The ledger contains {len(attempts)} attempts, {replacements} {replacement_label}, and {posts} real provider POSTs. Every planned slot remains in the denominator.",
        "",
        ("| Workload | Model | Conformant | Confirmed defects | Other failed checks | Incomplete | No binary | Qualified / 3 |"
         if behavioral else "| Workload | Model | Binaries | Verified | Defects | Open | Qualified / 3 |"),
        ("| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |"
         if behavioral else "| --- | --- | ---: | ---: | ---: | ---: | ---: |"),
    ]
    for c in cells:
        prefix = f"| {DISPLAY[c['workload']]} | {c['model'].title()} |"
        if behavioral:
            text.append(f"{prefix} {c['conformant']} | {c['defects']} | {c['failed_checks']} | "
                        f"{c['inconclusive']} | {c['no_binary']} | {c['qualified']} |")
        else:
            text.append(f"{prefix} {c['binaries']} | {c['verified']} | {c['defects']} | {c['inconclusive']} | {c['qualified']} |")
    if paired:
        from condition_results import comparison
        text = text[:5] + comparison(cells, draws, names) + [
            "", f"The ledger contains {len(attempts)} attempts, {replacements} {replacement_label}, and "
            f"{posts} real provider POSTs. All {n} planned draws remain in the denominator."
        ]
    if mode == "fresh" and not behavioral:
        opened = [r for r in draws if r["initial_status"] == "inconclusive" and r["elf_sha256"]]
        outcomes = Counter(r["status"] for r in opened)
        gains = Counter(r["workload"] for r in opened if r["status"] == "verified")
        text += [
            "",
            "## What the added checks resolved",
            "",
            f"On these fresh draws the original checks left {len(opened)} binaries inconclusive. "
            f"The added checks verified {outcomes['verified']}, confirmed defects in {outcomes['defect']}, "
            f"and left {outcomes['inconclusive']} inconclusive.",
        ]
        if gains:
            by_workload = ", ".join(f"{DISPLAY[w]} ({n})" for w, n in gains.most_common())
            text += ["", f"Newly verified draws by workload were {by_workload}."]
        unresolved = [r for r in draws if r["status"] == "inconclusive"]
        if unresolved:
            text += ["", "| Workload | Draw | Open checks |", "| --- | --- | --- |"]
            for r in unresolved:
                notes = list(r["verification_open"])
                if r["remaining_offsets"]:
                    notes.append(f"{len(r['remaining_offsets'])} changed instruction offsets")
                if r.get("proof_reason"):
                    notes.append(str(r["proof_reason"]).replace("|", "\\|").replace("\n", " "))
                if r.get("proof_open_shapes"):
                    notes.append(f"{len(r['proof_open_shapes'])} bounded input shapes")
                text.append(f"| {DISPLAY[r['workload']]} | {r['variant']} | {', '.join(notes)} |")
    (output / "draws.md").write_text(draw_table(draws))
    elapsed = (
        max(datetime.fromisoformat(o["end_utc"].replace("Z", "+00:00")) for o in meta)
        - min(datetime.fromisoformat(o["start_utc"].replace("Z", "+00:00")) for o in meta)
    ).total_seconds()
    text += [
        "",
        f"The recorded workload execution windows span {elapsed / 3600:.2f} hours. The candidate comparisons include {sum(o['timed_launches'] for o in meta):,} timed process launches across screening and holdout. Workloads can overlap on separate reserved hosts.",
        "",
        "[Human-readable per-draw table](draws.md) · [Per-draw results and open obligations](draws.csv) · [GCC controls, production and verification time](arms.csv) · [Timing by input family](families.csv) · [Cell denominators and binomial intervals](cells.csv) · [All provider attempts](attempts.csv) · [Linked footprint measurements](footprints.json)",
        "",
        ("Behavioral conformance covers the tested inputs, API state, ABI and memory checks. A speedup also requires "
         "the lower pointwise 95% confidence bound for GCC time divided by candidate time to exceed 1.02 on both "
         "screen and holdout. Three draws per model and routine give limited precision about model reliability."
         if behavioral else "Throughput is GCC process time divided by candidate process time with the same fixed driver. Verification requires the native, ABI, applicable proof and changed-instruction checks. Qualification also requires both paired 95% lower bounds above 1.02. Intervals describe measurement noise for a single implementation. Three draws per model and workload give limited precision about model reliability."),
        "",
        ("The draw table records proof outcomes, trace gaps and replayable discrepancies separately. A trace gap "
         "triggers a common reserve set for the workload. Confirmed native discrepancies disqualify a draw."
         if behavioral else "The primary rules allow zero minutes of new human proof work per binary. Unsupported loop invariants, solver limits and untraced changed instructions remain explicit in the draw table. Observed verification costs cover the recorded components. The supplemental stage includes the GCC reference launches needed to check that candidate."),
        "",
        "## Offline replay",
        "",
        "From the project root, run the following command.",
        "",
        "```sh",
        f"python3 experiment/verify.py report/{cid}",
        "```",
        "",
        "[Campaign manifest and packet inventory](campaign.json)",
    ]
    if mode == "rehearse" and "jsmn" in names:
        text += [
            "",
            "The jsmn Sol draw 1 slot exercised the replacement policy. Its first fixture is the historical overload and its selected answer is the later supplemental provider draw. Both source-response hashes appear in the attempt ledger.",
        ]
    if sig == DRESS_RULES:
        text += [
            "",
            "[Source frozen for this rehearsal](registration-source.tgz). The publication runner also handles an unstructured HTTP 429 as a terminal failure and checks dependencies before a paid run. The release also confirms minimized deep-native mismatches against both GCC controls and independently checks full-prefix parser witnesses. A durable six-hour deadline now records an explicit inconclusive result if the registered audit runs out of time. All rehearsal receipts and verdicts are revalidated by the release code.",
        ]
    elif (mode, cid, sig) == ("fresh", "blog-01", BLOG_RULES) and "croaring-search" in names:
        terra3 = next(r for r in draws if r["workload"] == "croaring-search" and r["variant"] == "terra-3")
        independent_replays = check_independent_replay(report, terra3)
        text += [
            "",
            "## CRoaring proof-engine interruption",
            "",
            "After timing, the pinned angr engine raised `SimOperationError` while evaluating a 32-bit AND. The worker stopped before finishing the registered bounded proofs. It resumed from completed proof records with a one-line error handler that records unsupported cases as `unknown`. The recovery preserved the six receipts, linked binaries, timing samples, proof domains and original six-hour deadline. It made no new submissions or human invariant proposals. Recorded proof-stage durations can omit work from the interrupted arm. The workload’s wall time includes the interruption.",
            "",
            "The CRoaring evidence packet contains the traceback, the resumed driver, the exact proof source and hashes of the inputs used at restart. The offline verifier checks these against the measurements. The release includes the same error handler for future draws. [Source frozen before submission](registration-source.tgz)",
            "",
            f"The automatic induction procedure recognized none of the six fresh search loops. An independent native replay of Terra draw 3 reproduced the same {len(terra3['proof_open_shapes'])} unsupported shapes out of {terra3['proof_domain_cases']}, at lengths 8 and 9. [Independent replay receipt](croaring-terra3-replay.json)",
            "",
            "```sh",
            "python -B experiment/replay.py report/blog-01 croaring-search terra-3 proof --cpu 1",
            "```",
            "",
            "Offline regeneration sums verification durations in the lab interpreter’s recorded order. This reproduces the final displayed decimal of a parser replay cost across Python versions. The archived process timings and verdicts are preserved.",
        ]
    elif original and mode == "rehearse":
        text += [
            "",
            "[Source frozen for the native run](registration-source.tgz). The publication text reports timing wins and verified speedups separately. Every draw uses the evidence and scoring rules frozen before the rehearsal.",
        ]
    if full:
        text += ["", "[Routine footprint versus held-out runtime](footprint-runtime.png)"]
        if render_figure:
            figure(output)
            (output / "figure.sha256").write_text(digest(output / "footprint-runtime.png") + "\n")
    (output / "RESULTS.md").write_text("\n".join(text) + "\n")
    files = [
        "RESULTS.md",
        "draws.md",
        "draws.csv",
        "arms.csv",
        "families.csv",
        "cells.csv",
        "attempts.csv",
        "footprints.json",
    ]
    manifest = dict(
        id=cid,
        mode=mode,
        rules_sha256=sig,
        workloads=list(names),
        complete_matrix=full,
        registration_source=original,
        packets=packets,
        slots=n,
        real_posts=posts,
        recorded_attempts=len(attempts),
        binaries=binaries,
        qualified=wins,
        verdicts=dict(counts),
        metadata=meta,
        files={f: digest(output / f) for f in files},
    )
    if full:
        image = (
            output / "footprint-runtime.png" if render_figure else report / "footprint-runtime.png"
        )
        manifest["figure"] = {"sha256": digest(image), "data_sha256": manifest["files"]["arms.csv"]}
    if independent_replays:
        manifest["independent_replays"] = independent_replays
    if output != report and render_figure:
        for name in (*original, *independent_replays):
            shutil.copyfile(report / name, output / name)
    native.dump(output / "campaign.json", manifest)


def figure(out):
    from figure import draw

    draw(out / "arms.csv", out / "footprint-runtime.png")
