"""Single-submission provider transport with durable receipts and response-ID recovery."""
from contextlib import contextmanager
import datetime as dt
import fcntl
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import tempfile
import time
CAP = 128000
DEFAULT_TAG = "benchmark-compilers-vs-models"


def now():
    return dt.datetime.now(dt.timezone.utc).isoformat()


def auth_headers():
    key = os.environ.get("OPENAI_API_KEY")
    if not key:
        raise ValueError("OPENAI_API_KEY is missing on the trusted controller")
    headers = {"Authorization": "Bearer " + key, "Content-Type": "application/json"}
    if os.environ.get("OPENAI_PROJECT_ID"):
        headers["OpenAI-Project"] = os.environ["OPENAI_PROJECT_ID"]
    return headers


def _read(path):
    return json.loads(path.read_bytes())


def _json(data):
    return (json.dumps(data, indent=2, sort_keys=True, allow_nan=False) + "\n").encode()


def _save(path, data):
    # Caller holds the experiment lock. Re-entry never modifies a recorded artifact.
    if path.exists():
        if path.read_bytes() != data:
            raise ValueError(f"different content for existing {path.name}")
        return
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as fp:
        name = Path(fp.name)
        try:
            fp.write(data)
            fp.flush()
            os.fsync(fp.fileno())
        except BaseException:
            name.unlink()
            raise
    try:
        os.replace(name, path)
        fd = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    finally:
        name.unlink(missing_ok=True)


@contextmanager
def _lock(run_dir):
    run_dir = Path(run_dir)
    run_dir.mkdir(exist_ok=True, parents=True)
    with (run_dir / ".request.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield


def _headers(context):
    if not context["project"] or context["project"] != os.getenv("OPENAI_PROJECT_ID"):
        raise ValueError("billing project differs from frozen request")
    if context["experiment"] != os.getenv("EXPERIMENT_TAG", DEFAULT_TAG):
        raise ValueError("experiment tag differs from frozen request")
    return auth_headers()
PENDING = {"queued", "in_progress"}
RETRY_GET = {408, 409, 429, 500, 502, 503, 504}


def _response_id(value):
    if not isinstance(value, str) or not re.fullmatch(r"resp_[a-zA-Z0-9_-]{1,192}", value):
        raise ValueError("expected the API's response ID (resp_...)")
    return value


def _exchange(method, path, headers, payload=None):
    """One HTTPS connection and exactly one HTTP operation, without automatic retries."""
    conn = http.client.HTTPSConnection("api.openai.com", timeout=90)
    try:
        conn.request(method, path, body=payload, headers=headers)
        reply = conn.getresponse()
        return (reply.status, {"request_id": reply.getheader("x-request-id"),
                               "project_returned": reply.getheader("openai-project")}, reply.read())
    finally:
        conn.close()


def _identify(data, body, returned_project, expected_project, expected_id=None):
    rid = _response_id(data.get("id"))
    if expected_id is not None and rid != expected_id:
        raise ValueError("provider returned a different response ID")
    if returned_project not in (None, expected_project):
        raise ValueError("provider returned a different project")
    for key in ("metadata", "model", "max_output_tokens"):
        if data.get(key) != body[key]:
            raise ValueError(f"response {key} does not match the frozen submission")
    for key, value in body["reasoning"].items():
        if (data.get("reasoning") or {}).get(key) != value:
            raise ValueError(f"response reasoning.{key} does not match the frozen submission")
    return rid


def _elapsed(attempt):
    return (dt.datetime.now(dt.timezone.utc) - dt.datetime.fromisoformat(attempt["started_utc"])).total_seconds()


def digest(data):
    return hashlib.sha256(data).hexdigest()


def save_json(path, value):
    _save(path, _json(value))


def extract_solution(slot, result, ids, decode_answer=None):
    if result.get("status") != "completed":
        return {"status": result.get("status", "provider_error"), "details": result.get("incomplete_details")}
    texts = []
    for item in result.get("output", []):
        if item.get("type") == "message":
            for part in item.get("content", []):
                if part.get("type") == "refusal":
                    return {"status": "refused"}
                if part.get("type") == "output_text":
                    texts.append(part["text"])
    text = "".join(texts)
    _save(slot / "response.txt", text.encode())
    fields, answer = decode_answer(text, ids)
    if answer is not None:
        save_json(slot / "solution.json", answer)
    return fields


def observe(slot, body, plan, transport, raw, expected_id=None, decode_answer=None):
    result = json.loads(raw)
    rid = _identify(result, body, transport["project_returned"], plan["project"], expected_id)
    save_json(slot / "response-id.json", {"response_id": rid})
    if result["status"] in PENDING:
        return {"status": result["status"], "response_id": rid}
    _save(slot / "response.json", raw)
    attempt = _read(slot / "attempt.json")
    receipt = dict(attempt, **transport, response_id=rid, ended_utc=now(),
                   total_seconds=_elapsed(attempt), usage=result.get("usage"),
                   reasoning_returned=result.get("reasoning"), model_returned=result.get("model"),
                   service_tier=result.get("service_tier"), billed_amount=None,
                   billing_status="awaiting cost-monitor reconciliation",
                   provider_created_at=result.get("created_at"), provider_completed_at=result.get("completed_at"))
    if isinstance(receipt["provider_completed_at"], (int, float)) and isinstance(receipt["provider_created_at"], (int, float)):
        receipt["provider_elapsed_seconds"] = receipt["provider_completed_at"] - receipt["provider_created_at"]
    receipt.update(extract_solution(slot, result, plan["functions"], decode_answer))
    save_json(slot / "receipt.json", receipt)
    return receipt


def submit_slot(slot, arm, plan, body, decode_answer=None):
    with _lock(slot):
        if (slot / "receipt.json").exists():
            return _read(slot / "receipt.json")
        if (slot / "response-id.json").exists():
            return dict(_read(slot / "response-id.json"), status="ready_to_poll")
        if (slot / "create-response.json").exists():
            return observe(slot, body, plan, _read(slot / "create-headers.json"),
                           (slot / "create-response.json").read_bytes(), decode_answer=decode_answer)
        if (slot / "attempt.json").exists():
            return {"status": "indeterminate", "client_request_id": body["metadata"]["run"],
                    "diagnostic": "previous POST reserved this slot; reconcile the original response ID"}
        headers = _headers(plan)
        uid = body["metadata"]["run"]
        headers["X-Client-Request-Id"] = uid
        payload = (slot / "request.json").read_bytes()
        if json.loads(payload) != body:
            raise ValueError("request differs from verified submission")
        attempt = {"client_request_id": uid, "started_utc": now(), "metadata": body["metadata"],
                   "request_sha256": digest(payload), "project_requested": plan["project"],
                   "model_requested": body["model"], "max_output_tokens": CAP, "arm": arm}
        save_json(slot / "attempt.json", attempt)
        try:
            status, transport, raw = _exchange("POST", "/v1/responses", headers, payload)
        except (OSError, http.client.HTTPException) as exc:
            diagnostic = {"status": "indeterminate", "client_request_id": uid, "diagnostic": type(exc).__name__}
            save_json(slot / "post-error.json", diagnostic)
            return diagnostic
        transport["http_status"] = status
        save_json(slot / "create-headers.json", transport)
        if 200 <= status < 300:
            _save(slot / "create-response.json", raw)
            return observe(slot, body, plan, transport, raw, decode_answer=decode_answer)
        _save(slot / "http-error.json", raw)
        receipt = dict(attempt, **transport, status="http_error", ended_utc=now(),
                       total_seconds=_elapsed(attempt), billed_amount=None)
        try:
            error = json.loads(raw).get("error") or {}
            receipt.update(error_type=error.get("type"), error_code=error.get("code"), error_param=error.get("param"))
        except (ValueError, AttributeError):
            pass
        save_json(slot / "receipt.json", receipt)
        return receipt


def poll_slot(slot, plan, body, request_sha, once, interval, known_id=None, decode_answer=None):
    if not 1 <= interval <= 60:
        raise ValueError("poll interval must be between 1 and 60 seconds")
    while True:
        with _lock(slot):
            if (slot / "receipt.json").exists():
                return _read(slot / "receipt.json")
            attempt = _read(slot / "attempt.json")
            if attempt["request_sha256"] != request_sha:
                raise ValueError("attempt marker differs from frozen submission")
            saved_id = slot / "response-id.json"
            if saved_id.exists():
                rid = _response_id(_read(saved_id)["response_id"])
                if known_id and rid != known_id:
                    raise ValueError("requested recovery ID differs from saved response ID")
            else:
                rid = _response_id(known_id)
            headers = _headers(plan)
            event = {"utc": now(), "response_id": rid}
            try:
                status, transport, raw = _exchange("GET", "/v1/responses/" + rid, headers)
            except (OSError, http.client.HTTPException) as exc:
                event.update(status="poll_error", diagnostic=type(exc).__name__)
                retry = True
            else:
                event["http_status"] = status
                if status == 200:
                    transport["http_status"] = status
                    result = observe(slot, body, plan, transport, raw, rid, decode_answer)
                    retry = result["status"] in PENDING
                    event["status"] = result["status"]
                else:
                    event["status"] = "poll_error"
                    retry = status in RETRY_GET
            with (slot / "polls.jsonl").open("a", encoding="utf-8") as log:
                log.write(json.dumps(event) + "\n")
                log.flush()
                os.fsync(log.fileno())
            if not retry or once:
                return _read(slot / "receipt.json") if (slot / "receipt.json").exists() else event
        time.sleep(interval)
