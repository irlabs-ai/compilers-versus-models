"""Apply the frozen additional checks once to a new arm from the registered nine-workload harness."""

import argparse
import gzip
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from common import ROOT, REG, digest, native, read, require, sha, target
from campaign import check_work
from obligations import certify
import metrics


def fresh_proof(run, w, arm, out, hint):
    import z3
    from proof import run_goal
    from refinements import refine_query
    from search_certificate import certify as search
    from proofs import product_words, product_cases

    audit = run / "candidate-audit"
    parent = read(audit / "proof-outcomes.json")["arms"][arm]
    require(parent["elf_sha256"] == digest(target(run, arm)[0]), "proof input identity")
    if w == "mini-gmp-addmul":
        # Copy only single-arm metadata and its immutable SMT inputs into this fresh workspace.
        dest = out / "carry"
        dest.mkdir()
        p = dest / w / "symbolic"
        p.mkdir(parents=True)
        incoming = audit / w / "symbolic"
        s = read(incoming / "symbolic.json")
        s["arms"] = {arm: s["arms"][arm]}
        native.dump(p / "symbolic.json", s)
        shutil.copytree(incoming / "goals", p / "goals")
        p = dest / "product-proof"
        p.mkdir()
        s = read(audit / "product-proof/products.json")
        s["arms"] = {arm: s["arms"][arm]}
        native.dump(p / "products.json", s)
        product_words.run(dest)
        carry = product_cases.run(dest)["arms"][arm]
        proved = {tuple(r["shape"]) for r in carry if r["status"] == "passed"}
        goals = out / "goals"
        goals.mkdir()
        rows = []
        for q in s["arms"][arm]:
            shape = tuple(q["shape"])
            if list(shape) not in parent["open_cases"] or shape in proved:
                continue
            raw = gzip.decompress((incoming / "goals" / (q["original"] + ".smt2.gz")).read_bytes())
            r = run_goal(raw, goals, q["original"])
            rows.append(dict(r, shape=shape))
            if r["z3"] == r["cvc5"] == "unsat":
                proved.add(shape)
        return {
            "passed": parent["false_condition_detected"]
            and all(tuple(x) in proved for x in parent["open_cases"]),
            "integer_queries": rows,
            "carry_proved": sorted(proved),
        }
    exe, full, _ = target(run, arm)
    rows = []
    folder = audit / "search-proof" / arm
    if (folder / "verdict.json").is_file():
        subject = {
            "registered": True,
            "elf_sha256": digest(exe),
            "text_sha256": read(folder / "schema.json")["text_sha256"],
        }
    else:
        subject = search(exe, full, out / "induction", hint=hint)
        folder = out / "induction/search-proof/input"
    marker = folder / "verdict.json"
    if not marker.exists():
        return {"passed": False, "induction": subject}
    v = read(marker)
    closed = True
    goals = out / "goals"
    goals.mkdir()
    saw_negative = False
    for q in v["obligations"]:
        if q["expected"] == "sat" and q["z3"] == q["cvc5"] == "sat":
            saw_negative = True
        if q["expected"] == q["z3"] == q["cvc5"]:
            continue
        h = q["sha256"]
        raw = gzip.decompress((folder / "goals" / (h + ".smt2.gz")).read_bytes())
        require(sha(raw) == h, "induction parent")
        if q["expected"] != "unsat":
            closed = False
            continue
        try:
            initial = run_goal(raw, goals, h)
        except ValueError as exc:
            initial = {"unsupported": str(exc)}
        record = {"parent": h, "integer": initial}
        rows.append(record)
        if initial.get("z3") == initial.get("cvc5") == "unsat":
            continue
        record["refinement"] = refine_query(raw, goals, q["phase"])
        closed &= record["refinement"]["passed"]
    # A complete phase roster and a path to return are still mandatory even when every SMT leaf closes.
    schema = read(folder / "schema.json")
    phases = {k: read(folder / (k + ".json")) for k in ["entry", *schema["cuts"]]}
    reachable = {"entry"}
    for _ in phases:
        reachable.update(k for p in list(reachable - {"return"}) for k in phases[p]["edges"])
    full = (
        reachable == set(phases) | {"return"}
        and all(x["obligations"] for x in phases.values())
        and not v["phase_errors"]
        and saw_negative
        and closed
    )
    return {
        "passed": bool(parent["false_condition_detected"] and not parent["open_cases"] and full),
        "induction": subject,
        "refinements": rows,
    }
