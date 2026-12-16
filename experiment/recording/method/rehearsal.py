"""Replay archived answer text through an in-process provider with synthetic identities."""

import argparse
import hashlib
import json
from pathlib import Path
from unittest.mock import patch
from archive import ROOT, require
from suite_worker import bench, native
import transport


def make_fixture(work, source, destination, replacement=None):
    rows = {}
    for arm in bench.MODELS:
        slots = [source / arm]
        if arm == "sol-1" and replacement is not None:
            slots.append(replacement)
        rows[arm] = []
        for slot in slots:
            raw = native.load(slot / "response.json")
            body = native.load(slot / "request.json")
            require(
                raw["metadata"] == body["metadata"]
                and body["metadata"]["workload"] == work
                and body["metadata"]["draw"] == arm,
                "historical fixture identity",
            )
            row = {
                "raw_response_sha256": native.digest(slot / "response.json"),
                "instructions_sha256": transport.digest(body["instructions"].encode()),
                "input_sha256": transport.digest(body["input"].encode()),
            }
            if raw["status"] == "completed":
                row["answer"] = (slot / "response.txt").read_text()
            else:
                require(
                    raw["status"] == "failed"
                    and raw["error"]["code"] == "server_is_overloaded"
                    and raw["output"] == []
                    and raw["usage"] is None,
                    "unexpected fixture response",
                )
                row["capacity_error"] = True
            rows[arm].append(row)
    destination.parent.mkdir(exist_ok=True, parents=True)
    native.dump(destination, rows)


def fixture_answer(work, arm, row):
    if bench.prompts.condition(arm) != "bare":
        return row["answer"]
    spec = native.load(ROOT / "workloads" / work / "spec.json")
    original = json.loads(row["answer"])
    asm = original["functions"][spec["symbol"]]
    original["functions"] = {"fn": bench.gas.neutralize(asm, bench.prompts.aliases(spec))}
    return json.dumps(original)


def exchange(run, work):
    rows = native.load(ROOT / "fixtures" / (work + ".json"))

    def mock(method, path, headers, payload=None):
        if method == "GET" and path.startswith("/v1/models/"):
            return (
                200,
                {"project_returned": "rehearsal"},
                json.dumps({"id": path.split("/")[-1]}).encode(),
            )
        require(method == "POST" and path == "/v1/responses", "unexpected fixture operation")
        body = json.loads(payload)
        arm = body["metadata"]["draw"]
        uid = body["metadata"]["run"]
        reserved = [
            d
            for d in (run / "attempts" / arm).iterdir()
            if (d / "attempt.json").is_file()
            and native.load(d / "attempt.json")["client_request_id"] == uid
        ]
        require(len(reserved) == 1, "missing or duplicate reservation")
        row = rows[bench.prompts.fixture_slot(arm)][int(reserved[0].name) - 1]
        spec = native.load(ROOT / "workloads" / work / "spec.json")
        system, listing, _, _ = bench.prompts.interface(run, spec, arm)
        require(body["instructions"] == system.read_text() and body["input"] == listing.read_text(),
                "rehearsal request differs from the frozen build")
        raw = {
            k: body[k]
            for k in ("metadata", "model", "reasoning", "max_output_tokens", "service_tier")
        }
        raw.update(
            id="resp_fixture_" + uid.replace("-", ""),
            usage=None,
            status="failed" if row.get("capacity_error") else "completed",
            output=[]
            if "answer" not in row
            else [{"type": "message", "content": [{"type": "output_text", "text": fixture_answer(work, arm, row)}]}],
            error={"code": "server_is_overloaded"} if row.get("capacity_error") else None,
            fixture_sha256=row["raw_response_sha256"],
        )
        return (
            200,
            {"request_id": "fixture_" + uid, "project_returned": "rehearsal"},
            json.dumps(raw).encode(),
        )

    return patch.object(transport, "_exchange", mock)


if __name__ == "__main__":
    p = argparse.ArgumentParser(
        description="Reconstruct a rehearsal fixture from existing archived slots"
    )
    p.add_argument("workload")
    p.add_argument("source", type=Path)
    p.add_argument("destination", type=Path)
    p.add_argument("--replacement", type=Path)
    a = p.parse_args()
    make_fixture(a.workload, a.source, a.destination, a.replacement)
