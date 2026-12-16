"""Account for each submission separately from its logical draw and promote one terminal receipt."""

import concurrent.futures
import json
import shutil
import tarfile
import time
from pathlib import Path
from types import SimpleNamespace
from archive import ROOT, digest, require
from suite_worker import bench, native, request
import transport


def copy_immutable(src, dest):
    transport._save(dest, src.read_bytes())


def retry_reason(slot):
    receipt = native.load(slot / "receipt.json")
    if receipt["status"] == "failed" and receipt.get("response_id"):
        raw = native.load(slot / "response.json")
        if (
            raw["id"] == receipt["response_id"]
            and raw["status"] == "failed"
            and raw.get("output") == []
            and "usage" in raw
            and raw["usage"] is None
            and (raw.get("error") or {}).get("code") == "server_is_overloaded"
        ):
            return "terminal empty capacity failure"
    if (
        receipt["status"] == "http_error"
        and receipt.get("http_status") == 429
        and receipt.get("error_code") == "rate_limit_exceeded"
    ):
        raw = native.load(slot / "http-error.json") if (slot / "http-error.json").exists() else {}
        if (
            (raw.get("error") or {}).get("code")
            == receipt.get("error_code")
            == "rate_limit_exceeded"
        ):
            return "HTTP 429 rate limit rejection"
    return None


def arguments(run, work, arm, index, prepare=False, known_id=None):
    spec = native.load(ROOT / "workloads" / work / "spec.json")
    system, listing, entry, visible_work = bench.prompts.interface(run, spec, arm)
    return SimpleNamespace(
        slot=run / "attempts" / arm / f"{index:02}",
        workload=visible_work,
        model=arm,
        condition=bench.prompts.condition(arm) or request.CONDITION,
        instructions_file=system,
        input_file=listing,
        functions=[entry],
        format="functions",
        prepare_only=prepare,
        known_response_id=known_id,
    )


def check_body(run, work, arm, slot, mode):
    body = native.load(slot / "request.json")
    plan = native.load(slot / "plan.json")
    expected = arguments(run, work, arm, 1)
    meta = body["metadata"]
    require(
        meta["workload"] == expected.workload
        and meta["draw"] == arm
        and meta["experiment"] == transport.DEFAULT_TAG
        and meta["condition"] == expected.condition
        and meta["run"] == plan["client_request_id"]
        and digest(slot / "request.json") == plan["request_sha256"],
        "draw identity",
    )
    require(
        body["model"] == request.MODEL_IDS[arm]
        and body["reasoning"] == request.MATCHED_REASONING
        and body["max_output_tokens"] == 128000
        and body["tools"] == []
        and body["service_tier"] == "default"
        and body["background"]
        and body["store"]
        and body["truncation"] == "disabled"
        and plan["functions"] == expected.functions
        and body["input"] == expected.input_file.read_text()
        and body["instructions"] == expected.instructions_file.read_text(),
        "draw configuration or prompt",
    )
    return body


def signature(body):
    return dict(body, metadata={k: v for k, v in body["metadata"].items() if k != "run"})


def describe(slot):
    r = native.load(slot / "receipt.json")
    record = {
        "client_id": r["client_request_id"],
        "response_id": r.get("response_id"),
        "status": r["status"],
        "request_sha256": digest(slot / "request.json"),
        "receipt_sha256": digest(slot / "receipt.json"),
        "seconds": r["total_seconds"],
        "usage": r.get("usage"),
        "capacity_failure": retry_reason(slot),
    }
    return record


def validate_attempt(run, work, arm, slot, mode):
    body = check_body(run, work, arm, slot, mode)
    r = native.load(slot / "receipt.json")
    a = native.load(slot / "attempt.json")
    require(
        r["client_request_id"] == a["client_request_id"] == body["metadata"]["run"]
        and a["request_sha256"] == r["request_sha256"] == digest(slot / "request.json")
        and a["metadata"] == r["metadata"] == body["metadata"]
        and a["project_requested"]
        == r["project_requested"]
        == native.load(slot / "plan.json")["project"],
        "attempt identity",
    )
    request.verify_response_settings(r, arm)
    if r.get("response_id"):
        raw = native.load(slot / "response.json")
        require(
            raw["id"] == r["response_id"] == native.load(slot / "response-id.json")["response_id"]
            and raw["metadata"] == body["metadata"]
            and raw["reasoning"] == r["reasoning_returned"]
            and raw["model"] == r["model_returned"]
            and raw.get("usage") == r.get("usage")
            and raw["max_output_tokens"] == body["max_output_tokens"],
            "raw response identity",
        )
        require(
            raw["status"] == "completed" or raw["status"] == r["status"],
            "terminal response mismatch",
        )
    return body


def process(run, work, arm, mode, limits):
    records = []
    first = None
    for index in range(1, limits["max_attempts_per_slot"] + 1):
        args = arguments(run, work, arm, index)
        slot = args.slot
        request.prepare(args)
        body = check_body(run, work, arm, slot, mode)
        if first is None:
            first = signature(body)
        require(
            signature(body) == first
            and body["metadata"]["run"] not in [r["client_id"] for r in records],
            "replacement changed the request or reused an identity",
        )
        if mode == "fresh" and index > 1 and not (slot / "attempt.json").exists():
            time.sleep(limits["capacity_backoff_seconds"])
        outcome = request.run(args)
        require(
            (slot / "receipt.json").is_file(),
            f"{work}/{arm} attempt {index} needs reconciliation: {outcome.get('status')} client {body['metadata']['run']}",
        )
        validate_attempt(run, work, arm, slot, mode)
        records.append(describe(slot))
        if not records[-1]["capacity_failure"]:
            break
    dest = run / arm
    dest.mkdir(exist_ok=True)
    for p in slot.iterdir():
        if p.is_file() and not p.name.startswith("."):
            copy_immutable(p, dest / p.name)
    transport.save_json(
        dest / "attempt-chain.json", {"mode": mode, "selected": index, "attempts": records}
    )


def submit(run, work, mode, rules):
    limits = native.load(ROOT / "register.json")
    bodies = {}
    for arm in bench.prompts.slots(run):
        args = arguments(run, work, arm, 1, True)
        request.run(args)
        check_body(run, work, arm, args.slot, mode)
        bodies[arm] = digest(args.slot / "request.json")
    freeze = {
        "mode": mode,
        "workload": work,
        "requests": bodies,
        "rules_sha256": rules,
        "precision_sha256": digest(run / "precision.json"),
        "control_audit_sha256": digest(run / "control-audit/native-summary.json"),
        "behavior_sha256": digest(run / "behavior/freeze.json"),
    }
    transport.save_json(run / "submission-freeze.json", freeze)
    # Each two-request wave contains both conditions for the same model and draw.
    # Shuffle the six waves and flip their internal order before any answers are seen.
    import random
    slots = bench.prompts.slots(run)
    if slots == bench.prompts.SLOTS:
        rng = random.Random("publication-prompt-order-v1/" + work)
        waves = [[f"{model}-{kind}-{i}" for kind in bench.prompts.CONDITIONS]
                 for model in ("terra", "sol") for i in (1, 2, 3)]
        rng.shuffle(waves)
        for pair in waves:
            rng.shuffle(pair)
    else:
        waves = [slots]
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        for wave in waves:
            list(pool.map(lambda arm: process(run, work, arm, mode, limits), wave))


def verify_chains(run, work, mode, rules):
    from recorded_method import behavioral_rules
    limits = native.load(ROOT / "register.json")
    summary = {}
    initial = {}
    for arm in bench.prompts.slots(run):
        selected = run / arm
        chain = native.load(selected / "attempt-chain.json")
        n = chain["selected"]
        prev = None
        records = []
        require(
            chain["mode"] == mode and 1 <= n <= limits["max_attempts_per_slot"], "attempt count"
        )
        folders = run / "attempts" / arm
        require(
            {p.name for p in folders.iterdir()} == {f"{i:02}" for i in range(1, n + 1)},
            "attempt roster",
        )
        for i in range(1, n + 1):
            slot = folders / f"{i:02}"
            body = validate_attempt(run, work, arm, slot, mode)
            if prev is None:
                initial[arm] = digest(slot / "request.json")
            else:
                require(
                    signature(prev) == signature(body) and records[-1]["capacity_failure"],
                    "replacement eligibility",
                )
            records.append(describe(slot))
            prev = body
        require(
            records == chain["attempts"]
            and (not records[-1]["capacity_failure"] or n == limits["max_attempts_per_slot"]),
            "attempt ledger",
        )
        for p in slot.iterdir():
            if p.is_file() and not p.name.startswith("."):
                require(digest(p) == digest(selected / p.name), "selected attempt bytes")
        summary[arm] = records
    require(
        native.load(run / "submission-freeze.json")
        == {
            "mode": mode,
            "workload": work,
            "requests": initial,
            "rules_sha256": rules,
            "precision_sha256": digest(run / "precision.json"),
            "control_audit_sha256": digest(run / "control-audit/native-summary.json"),
            **({"behavior_sha256": digest(run / "behavior/freeze.json")} if behavioral_rules(rules) else {}),
        },
        "pre-submission freeze",
    )
    return summary
