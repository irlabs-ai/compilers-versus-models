"""Reproduce a recorded native observation on its exact executable, without a provider request."""

import argparse
from pathlib import Path
import subprocess
import shutil
import sys
import tempfile
from archive import ROOT, require, digest
from lab_prepare import machine, clean_env
from publication import extract
from suite_worker import WORKLOADS, bench, native

sys.path.insert(0, str(ROOT / "validation"))
from campaign import launch
from common import symbol_bytes, target
from lanes import load_blob, validate_lanes


def replay_proof(run, work, arm, cpu, solver, verdict):
    """Rebuild a single arm's proof obligations from its published ELF in temporary storage."""
    from proof_records import proven

    audit = run / "candidate-audit"
    original = run / "original-candidate-audit"
    audit.rename(original)
    audit.mkdir()
    (audit / work).mkdir()
    inputs = native.load(original / "inputs.json")
    entries = native.load(original / "entrypoints.json")[work]
    labels = ["O0", "O3", arm]
    require(arm in inputs and arm in entries, "draw has no registered proof inputs")
    (audit / "artifacts").mkdir()
    for label in labels:
        elf = original / "artifacts" / (label + ".elf")
        require(
            digest(elf) == inputs[label]["elf_sha256"] == digest(target(run, label)[0]),
            "proof ELF identity",
        )
        shutil.copyfile(elf, audit / "artifacts" / elf.name)
    native.dump(audit / "native-summary.json", {"arms": labels})
    native.dump(audit / "inputs.json", {label: inputs[label] for label in labels})
    native.dump(audit / "entrypoints.json", {work: {label: entries[label] for label in labels}})
    pinned = ["taskset", "-c", str(cpu), solver, "-B"]
    subprocess.run(
        [*pinned, ROOT / "validation/prove.py", work, audit], env=clean_env(), check=True
    )
    subprocess.run(
        [*pinned, ROOT / "validation/verify_proofs.py", audit, work], env=clean_env(), check=True
    )
    out = run / "verification" / verdict["elf"]
    if out.exists():
        out.rename(run / "original-supplemental-proof")
    out.mkdir(parents=True)
    base = native.load(audit / "proof-outcomes.json")["arms"][arm]
    if base["status"] == "inconclusive" and work in ("mini-gmp-addmul", "croaring-search"):
        limits = native.load(ROOT / "validation/assurance-limits.json")["proof"]
        subprocess.run(
            [*pinned, ROOT / "validation/score.py", "proof", run, work, "--arm", arm],
            env=clean_env(),
            check=True,
            timeout=limits["fresh_proof_wall_seconds"],
        )
    actual = proven(run, work, arm, out)
    print(
        f"Published proof pass={verdict.get('proof_passed')}, replay pass={actual}, registered outcome={base['status']}"
    )
    require(
        actual == verdict.get("proof_passed"),
        "replayed solver outcome differs; investigate the recorded budgets and tool versions",
    )


def replay(report, work, arm, key, cpu, solver):
    machine(cpu)
    with extract(report / "evidence" / work) as (run, manifest):
        verdict = native.load(run / "verification/verdicts.json")[arm]
        require(verdict["elf"], "draw did not produce a binary")
        if key.startswith(("score/", "reserve/")):
            subprocess.run(["taskset", "-c", str(cpu), sys.executable, "-B",
                            ROOT / "validation/behavior_check.py", "replay", run, work,
                            "--lane", key, "--arm", arm], env=clean_env(), check=True)
            return
        out = run / "verification" / verdict["elf"]
        rep = verdict.get("verification_arm") or arm
        exe, full, obj = target(run, arm)
        require(digest(exe) == digest(target(run, rep)[0]) == verdict["elf"], "timed ELF")
        if key == "proof":
            replay_proof(run, work, arm, cpu, solver, verdict)
            return
        if key.startswith("deep-"):
            from base_witnesses import cases, streams, subject, confirmed

            require(
                key in confirmed(run, work, rep, out),
                "no confirmed minimized witness for this draw and lane",
            )
            for name, suite, witness, prefix in cases(run, work, rep):
                if key != name:
                    continue
                data, gold = streams(witness, prefix)
                expected = native.load(out / "deep-repeats.json")[key]
                for label in ("O0", "O3", rep):
                    exe = subject(run, work, label, suite)
                    for recorded in expected[label]:
                        actual, r = launch(exe, data)
                        require(
                            r["exit"] == 0
                            and not r["stderr"]
                            and r["stdout_sha256"] == recorded["stdout_sha256"]
                            and (actual == gold) == (label != rep),
                            "deep witness replay differs",
                        )
                print(f"{work}/{arm}/{key} reproduced the confirmed discrepancy")
                return
            raise ValueError("witness record missing")
        if key in ("ordinary", "audit", "witness", "memory"):
            data = (run / "corpus" / (key + ".in")).read_bytes()
            gold = (run / "corpus" / (key + ".out")).read_bytes()
            records = [launch(exe, data) for _ in range(2)]
            require(
                records[0][0] == records[1][0]
                and all(r["exit"] == 0 and not r["stderr"] for _, r in records),
                "native replay did not complete",
            )
            print(
                f"{work}/{arm}/{key} equality={records[0][0] == gold}, stdout sha256={records[0][1]['stdout_sha256']}"
            )
            return
        area = out / "native"
        checkpoint = area / ("confirmed-" + key + ".json")
        obs = native.load(checkpoint if checkpoint.parent == area and checkpoint.is_file() else area / "observations.json")
        validate_lanes(work, rep, obs, run, area)
        require(
            key in obs["fixtures"],
            "unknown native lane, recorded lanes: " + ", ".join(obs["fixtures"]),
        )
        lane = obs["arms"][rep]["lanes"][key]
        desc = obs["fixtures"][key]
        data = load_blob(area, desc["input"])
        gold = load_blob(area, desc["expected"])
        large = False
        if key.startswith("restarts-"):
            exe = run / "candidate-audit/jsmn/probes" / rep
        elif key == "wide-columns":
            exe = area / (rep + ".wide.probe")
            large = 48 << 30
        elif key in ("alignments", "marked-root") or key.startswith(("wide-", "sentinel-")):
            exe = area / (rep + ".probe")
            large = key.startswith(("wide-", "sentinel-"))
        trace = lane.get("trace")
        offsets = lane.get("offsets", [])
        if (work == "jsmn" and lane.get("confirmed") and key.startswith(("wide-", "sentinel-"))):
            data = load_blob(area, obs["arms"][rep]["full_witness"]["input"])
        if "full_trace" in lane:
            f = lane["full_trace"]
            data = load_blob(area, f["input"])
            trace = f["trace"]
            offsets = f["offsets"]
        actual, r = launch(exe, data, large)
        require(
            r["exit"] == lane["exit"]
            and r["stdout_sha256"] == lane["stdout_sha256"]
            and (actual == gold) == lane["passed"],
            "native output changed",
        )
        if trace and offsets:
            addr, code = symbol_bytes(
                full if exe == target(run, arm)[0] else exe, obs["arms"][rep]["symbol"]
            )
            with tempfile.TemporaryDirectory() as tmp:
                observer = Path(tmp) / "observer"
                subprocess.run(
                    ["gcc", "-O2", ROOT / "validation/probes/trace.c", "-o", observer], check=True
                )
                observed, t = launch(
                    exe, data, large, observer, [f"{addr + i:x}={code[i]:02x}" for i in offsets]
                )
                require(
                    observed == actual
                    and t["exit"] == 0
                    and not t["stderr"]
                    and sorted(pc - addr for pc in t["hits"]) == offsets,
                    "instruction trace changed",
                )
        print(
            f"{work}/{arm}/{key} matched the record, output bytes={len(actual)}, sha256={r['stdout_sha256']}, instruction offsets={offsets}"
        )
        if key == "rounding-witness":
            import struct

            bits, flags = struct.unpack("<QI", actual)
            print(f"binary64=0x{bits:016x} MXCSR=0x{flags:08x}")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("report", type=Path)
    p.add_argument("workload", choices=WORKLOADS)
    p.add_argument("arm", choices=bench.prompts.SLOTS + bench.prompts.HISTORICAL)
    p.add_argument("lane")
    p.add_argument("--cpu", type=int, default=1)
    p.add_argument("--proof-python", default=sys.executable)
    a = p.parse_args()
    replay(a.report.resolve(), a.workload, a.arm, a.lane, a.cpu, a.proof_python)
