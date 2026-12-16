"""Derive supplemental proof outcomes from the recorded parent queries and partitions."""

import gzip
from collections import Counter
from common import ROOT, digest, read, require, sha, symbol_bytes, target
from lanes import agreement, validate_refinement


def goal(folder, key):
    require(len(key) == 64 and all(c in "0123456789abcdef" for c in key), "invalid SMT digest")
    require(
        sha(gzip.decompress((folder / (key + ".smt2.gz")).read_bytes())) == key, "changed SMT query"
    )


def carry_closed(node, path, folder):
    require(node["path"] == path and len(path) <= 4, "carry split path")
    goal(folder, node["sha256"])
    if "branches" not in node:
        return agreement(node)
    require(node["split"] and len(node["branches"]) == 2, "non-exhaustive carry split")
    answers = [
        carry_closed(child, path + str(i), folder) for i, child in enumerate(node["branches"])
    ]
    return all(answers)


def prove_addmul(run, arm, out, result, parent):
    source = run / "candidate-audit/mini-gmp-addmul/symbolic"
    cases = {
        tuple(c["shape"]): c.get("concrete_sha256")
        for c in read(source / "symbolic.json")["arms"][arm]["cases"]
    }
    words = out / "carry/product-words-bounded"
    projections = {tuple(r["shape"]): r for r in read(words / "verdicts.json")["arms"][arm]}
    splits = out / "carry/product-cases"
    closed = set()
    for row in read(splits / "verdicts.json")["arms"][arm]:
        shape = tuple(row["shape"])
        p = projections[shape]
        require(
            p["original"] == cases[shape] and row["source"] == p["generalized"],
            "limb projection source",
        )
        goal(source / "goals", p["original"])
        goal(words / "goals", row["source"])
        good = carry_closed(row["tree"], "", splits / "goals")
        require(good == (row["status"] == "passed"), "carry verdict")
        if good:
            closed.add(shape)
    for row in result["integer_queries"]:
        shape = tuple(row["shape"])
        require(cases[shape] == row["parent"], "integer proof parent")
        goal(source / "goals", row["parent"])
        goal(out / "goals", row["lia"])
        if agreement(row):
            closed.add(shape)
    return parent["false_condition_detected"] and all(
        tuple(k) in closed for k in parent["open_cases"]
    )


def prove_search(run, arm, out, result, parent):
    exe, full, _ = target(run, arm)
    _, text = symbol_bytes(full, "binarySearch", exe)
    subject = result["induction"]
    require(
        subject["elf_sha256"] == digest(exe) and subject["text_sha256"] == sha(text),
        "induction target",
    )
    folder = (
        run / "candidate-audit/search-proof" / arm
        if subject.get("registered")
        else out / "induction/search-proof/input"
    )
    if not (folder / "verdict.json").exists():
        return False
    v = read(folder / "verdict.json")
    ident = read(folder / "identity.json")
    schema = read(folder / "schema.json")
    require(
        v["elf_sha256"] == ident["elf_sha256"] == digest(exe)
        and ident["schema"] == schema
        and schema["text_sha256"] == sha(text),
        "induction identity",
    )
    require(
        ident["checker_sha256"] == digest(ROOT / "proofs/search_ranges.py")
        and ident["crosscheck_sha256"] == digest(ROOT / "proofs/crosscheck.py"),
        "induction checker",
    )
    phases = {k: read(folder / (k + ".json")) for k in ["entry", *schema["cuts"]]}
    reached = {"entry"}
    for _ in phases:
        reached.update(x for k in tuple(reached - {"return"}) for x in phases[k]["edges"])
    # Known schemas and their exhaustive rank partitions are checked by verify_proofs.py.
    # The inferred single-loop schema has no rank partitions and must retain every original row.
    if not subject.get("registered"):
        from search_certificate import candidate_schema

        inv = read(out / "induction/inspection.json")
        require(
            schema == candidate_schema(inv) and not v["refinements"], "automatic invariant identity"
        )
        require(
            Counter(q["sha256"] for p in phases.values() for q in p["obligations"])
            == Counter(q["sha256"] for q in v["obligations"]),
            "missing induction obligations",
        )
    residual = {row["parent"]: row for row in result["refinements"]}
    all_closed = True
    negative = False
    for q in v["obligations"]:
        h = q["sha256"]
        goal(folder / "goals", h)
        if agreement(q):
            negative |= q["expected"] == "sat"
            continue
        if q["expected"] != "unsat" or h not in residual:
            all_closed = False
            continue
        row = residual[h]
        i = row["integer"]
        if "lia" in i:
            require(i["parent"] == h, "induction integer parent")
            goal(out / "goals", i["lia"])
        if agreement(i):
            continue
        f = row.get("refinement")
        closed = bool(f and f["parent"] == h and validate_refinement(f, out / "goals"))
        all_closed &= closed
    return bool(
        all_closed
        and negative
        and parent["false_condition_detected"]
        and not parent["open_cases"]
        and reached == set(phases) | {"return"}
        and all(p["obligations"] and "reason" not in p for p in phases.values())
    )


def proven(run, work, arm, out):
    parent = read(run / "candidate-audit/proof-outcomes.json")["arms"][arm]
    if parent["status"] in ("passed", "not_applicable"):
        return True
    if not (out / "proof.json").is_file():
        return False
    result = read(out / "proof.json")
    passed = (prove_addmul if work == "mini-gmp-addmul" else prove_search)(
        run, arm, out, result, parent
    )
    require(passed == result["passed"], "supplemental proof verdict")
    return passed
