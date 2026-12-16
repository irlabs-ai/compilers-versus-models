"""Reconstruct the two baselines and revised verdict from hash-bound, per-ELF observations."""

import csv
import gzip
import io
import json
import tarfile
from collections import Counter
from common import ROOT, REG, digest, native, read, require, sha, symbol_bytes, target
from binding import checked_offsets
from obligations import certify
import metrics


def agreement(q):
    return q.get("z3") == q.get("cvc5") == q.get("expected", "unsat")


def load_blob(area, key):
    data = gzip.decompress((area / "blobs" / (key + ".gz")).read_bytes())
    require(sha(data) == key, "altered payload")
    return data


def validate_refinement(row, goals):
    def query(key):
        require(
            sha(gzip.decompress((goals / (key + ".smt2.gz")).read_bytes())) == key,
            "refinement goal hash",
        )

    query(row["parent"])
    kids = row["children"]
    if row["method"] == "endpoint partition":
        require(
            sorted(tuple(k["choices"]) for k in kids)
            == [(False, False), (False, True), (True, False), (True, True)],
            "clamp partition",
        )
        answers = [validate_refinement(child, goals) for child in kids]
    else:
        if not kids:
            require(
                row["method"] == "negated conjunction" and not row["passed"], "empty refinement"
            )
            return False
        require(
            row["method"] == "negated conjunction"
            and 0 < len(kids) <= 32
            and (
                [k["part"] for k in kids] == list(map(str, range(len(kids))))
                or [k["part"] for k in kids] == [""]
            ),
            "postcondition partition",
        )
        answers = []
        for k in kids:
            query(k["parent"])
            integer = k.get("integers", {})
            lemma = k.get("low_word") or {}
            if "lia" in integer:
                require(integer["parent"] == k["parent"], "child root")
                query(integer["lia"])
            if lemma:
                query(lemma["lemma"])
                query(lemma["rewritten"])
            done = (
                agreement(k["bitvectors"])
                or agreement(integer)
                or (
                    lemma.get("lemma_z3") == lemma.get("lemma_cvc5") == "unsat" and agreement(lemma)
                )
            )
            quotient = k.get("quotient")
            if quotient:
                query(quotient["abstract"])
                valid = bool(quotient["lemmas"] and quotient["substitutions"])
                for group in quotient["lemmas"].values():
                    require(
                        set(group) == {"identity", "order", "equality control"},
                        "quotient lemma set",
                    )
                    for name, x in group.items():
                        query(x["goal"])
                        valid &= x["expected"] == (
                            "sat" if name == "equality control" else "unsat"
                        ) and agreement(x)
                if "lia" in quotient["integers"]:
                    query(quotient["integers"]["lia"])
                valid &= agreement(quotient["bitvectors"]) or agreement(quotient["integers"])
                require(valid == quotient["passed"], "quotient proof")
                done |= valid
            require(done == k["passed"], "child result")
            answers.append(done)
    require(all(answers) == row["passed"], "residual result")
    return row["passed"]


def validate_lanes(work, a, obs, run, area):
    exe, full, obj = target(run, a)
    arm = obs["arms"][a]
    sym = arm["symbol"]
    addr, code = symbol_bytes(full, sym, exe)
    require(
        arm["elf"] == digest(exe)
        and arm["object"] == digest(obj)
        and arm["address"] == addr
        and arm["text"] == sha(code),
        "wrong timed target",
    )
    reached = set()
    failures = []
    defect = None
    probes = {}
    if "probe" in arm:
        probes["probe"] = area / (a + ".probe")
    if "wide_probe" in arm:
        probes["wide_probe"] = area / (a + ".wide.probe")
    if "restart_probe" in arm:
        probes["restart_probe"] = run / "candidate-audit/jsmn/probes" / a
    for k, p in probes.items():
        desc = arm[k]
        base, data = symbol_bytes(p, sym)
        require(
            digest(p) == desc["elf"] and sha(data) == desc["text"] and desc["address"] == base,
            "wrong probe",
        )
        if desc["bound"]:
            require(
                checked_offsets(obj, full, p, sym) == (base, desc["relocations"]), "probe transfer"
            )
        elif a not in ("O0", "O3"):
            failures.append("probe identity: " + k)
    require(set(arm["lanes"]) == set(obs["fixtures"]), "incomplete native lane roster")
    for k, r in arm["lanes"].items():
        desc = obs["fixtures"][k]
        good = r["exit"] == 0 and r["stderr"] == [] and r["stdout_sha256"] == desc["expected"]
        require(good == r["passed"], "native comparator")
        if not good:
            failures.append(k)
        if r.get("confirmed"):
            if work == "jsmn" and k.startswith(("wide-", "sentinel-")):
                witness = arm["full_witness"]
                raw = load_blob(area, desc["input"])
                checks = witness["runs"]
                require(
                    witness["lane"] == k
                    and load_blob(area, witness["input"]) == bytes([raw[0] | 128]) + raw[1:]
                    and set(checks) == {"O0", "O3", a},
                    "parser defect input",
                )
                require(
                    all(v["exit"] == 0 and not v["stderr"] for v in checks.values())
                    and checks["O0"]["stdout_sha256"]
                    == checks["O3"]["stdout_sha256"]
                    == desc["expected"]
                    and checks[a]["stdout_sha256"] == r["stdout_sha256"],
                    "parser full-prefix witness",
                )
            repeat = r["repeat"]
            require(
                not good
                and r["exit"] == repeat["exit"] == 0
                and not repeat["stderr"]
                and r["stdout_sha256"] == repeat["stdout_sha256"]
                and load_blob(area, r["stdout_sha256"]) != load_blob(area, desc["expected"]),
                "unconfirmed discrepancy",
            )
            defect = k
        if "trace" in r:
            name = (
                "wide_probe"
                if k == "wide-columns"
                else "restart_probe"
                if k.startswith("restarts-")
                else "probe"
                if k.startswith(("wide-", "sentinel-")) or k in ("alignments", "marked-root")
                else None
            )
            base = arm[name]["address"] if name else addr
            tr = r["trace"]
            require(
                good
                and (name is None or arm[name]["bound"])
                and tr["exit"] == 0
                and not tr["stderr"]
                and tr["stdout_sha256"] == r["stdout_sha256"]
                and sorted(pc - base for pc in tr["hits"]) == r["offsets"],
                "trace/output mismatch",
            )
            if work == "jsmn" and k.startswith(("wide-", "sentinel-")) and k != "sentinel-parents":
                if "full_trace" in r:
                    f = r["full_trace"]
                    raw = load_blob(area, desc["input"])
                    require(
                        load_blob(area, f["input"]) == bytes([raw[0] | 128]) + raw[1:]
                        and set(f["controls"]) == {"O0", "O3"},
                        "reachable parser prefix",
                    )
                    complete = all(
                        q["exit"] == 0
                        and not q["stderr"]
                        and q["stdout_sha256"] == desc["expected"]
                        for q in (*f["controls"].values(), f["run"], f["trace"])
                    )
                    require(
                        complete == f["passed"]
                        and f["offsets"]
                        == (sorted(pc - base for pc in f["trace"]["hits"]) if complete else [])
                        and set(f["offsets"]) <= set(f["requested"]) <= set(r["offsets"]),
                        "full parser replay",
                    )
                    reached.update(f["offsets"])
                    if not complete:
                        failures.append("full prefix " + k)
            else:
                reached.update(r["offsets"])
    return reached, failures, defect
