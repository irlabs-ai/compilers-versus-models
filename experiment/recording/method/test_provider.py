"""Offline regression checks for the bounded replacement policy and durable attempt ledger."""

import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from provider import arguments, process, validate_attempt
from suite_worker import native, request
import transport


class AttemptPolicy(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.run_dir = Path(temp.name)
        build = self.run_dir / "build"
        build.mkdir()
        for name in ("instructions.txt", "model-input.txt"):
            (build / name).write_text("offline test prompt")
        env = patch.dict(
            os.environ,
            {
                "OPENAI_PROJECT_ID": "rehearsal",
                "OPENAI_API_KEY": "in-process-only",
                "EXPERIMENT_TAG": transport.DEFAULT_TAG,
            },
        )
        env.start()
        self.addCleanup(env.stop)
        self.posts = 0

    def response(self, kind, body):
        head = {"request_id": "fixture", "project_returned": "rehearsal"}
        if kind == "non_json_429":
            return 429, head, b"upstream unavailable"
        if kind in ("429", "insufficient_quota"):
            return (
                429,
                head,
                json.dumps(
                    {"error": {"code": "rate_limit_exceeded" if kind == "429" else kind}}
                ).encode(),
            )
        raw = {k: body[k] for k in ("metadata", "model", "reasoning", "max_output_tokens")}
        raw.update(
            id="resp_test_" + body["metadata"]["run"], status="completed", usage=None, output=[]
        )
        if kind in ("capacity", "used", "output", "other"):
            raw.update(
                status="failed",
                error={"code": "other" if kind == "other" else "server_is_overloaded"},
            )
            if kind == "used":
                raw["usage"] = {"input_tokens": 1}
            if kind == "output":
                raw["output"] = [{"type": "reasoning"}]
        if kind == "solution":
            raw["output"] = [
                {
                    "type": "message",
                    "content": [
                        {
                            "type": "output_text",
                            "text": json.dumps(
                                {"reason": "fixture", "functions": {"adler32_z": "ret"}}
                            ),
                        }
                    ],
                }
            ]
        if kind == "refused":
            raw["output"] = [
                {"type": "message", "content": [{"type": "refusal", "refusal": "fixture"}]}
            ]
        if kind == "lost":
            raise OSError("interrupted transport")
        return 200, head, json.dumps(raw).encode()

    def invoke(self, kinds):
        def mock(method, path, headers, payload=None):
            if method == "GET":
                self.assertTrue(path.startswith("/v1/models/"))
                return (
                    200,
                    {"project_returned": "rehearsal"},
                    json.dumps({"id": path.split("/")[-1]}).encode(),
                )
            self.assertEqual((method, path), ("POST", "/v1/responses"))
            kind = kinds[self.posts]
            self.posts += 1
            return self.response(kind, json.loads(payload))

        with patch.object(transport, "_exchange", mock):
            process(
                self.run_dir,
                "adler32",
                "sol-1",
                "rehearse",
                {"max_attempts_per_slot": 2, "capacity_backoff_seconds": 0},
            )
        return native.load(self.run_dir / "sol-1/attempt-chain.json")

    def test_capacity(self):
        chain = self.invoke(["capacity", "solution"])
        self.assertEqual(chain["selected"], 2)
        self.assertEqual(self.invoke([]), chain)
        self.assertEqual(self.posts, 2)
        self.assertEqual(len({x["client_id"] for x in chain["attempts"]}), 2)

    def test_rate_limited(self):
        self.assertEqual(self.invoke(["429", "solution"])["selected"], 2)

    def test_exhausted(self):
        self.assertEqual(self.invoke(["capacity", "capacity"])["selected"], 2)

    def test_used(self):
        self.assertEqual(self.invoke(["used"])["selected"], 1)

    def test_output(self):
        self.assertEqual(self.invoke(["output"])["selected"], 1)

    def test_other_error(self):
        self.assertEqual(self.invoke(["other"])["selected"], 1)

    def test_quota(self):
        self.assertEqual(self.invoke(["insufficient_quota"])["selected"], 1)

    def test_non_json_429(self):
        self.assertEqual(self.invoke(["non_json_429"])["selected"], 1)

    def test_refusal(self):
        self.assertEqual(self.invoke(["refused"])["selected"], 1)

    def test_invalid(self):
        self.assertEqual(self.invoke(["invalid"])["selected"], 1)

    def test_indeterminate(self):
        with self.assertRaisesRegex(ValueError, "needs reconciliation"):
            self.invoke(["lost"])
        with self.assertRaisesRegex(ValueError, "needs reconciliation"):
            self.invoke([])
        self.assertEqual(self.posts, 1)

    def test_recover_original_id(self):
        with self.assertRaisesRegex(ValueError, "needs reconciliation"):
            self.invoke(["lost"])
        args = arguments(self.run_dir, "adler32", "sol-1", 1)
        body = native.load(args.slot / "request.json")
        status, headers, data = self.response("solution", body)
        rid = json.loads(data)["id"]
        args.known_response_id = rid

        def recover(method, path, auth, payload=None):
            self.assertEqual((method, path), ("GET", "/v1/responses/" + rid))
            return status, headers, data

        with patch.object(transport, "_exchange", recover):
            self.assertEqual(request.run(args)["status"], "solution")
        self.assertEqual(self.invoke([])["selected"], 1)
        self.assertEqual(self.posts, 1)

    def test_tampering(self):
        self.invoke(["solution"])
        slot = arguments(self.run_dir, "adler32", "sol-1", 1).slot
        raw = native.load(slot / "response.json")
        raw["metadata"]["draw"] = "terra-2"
        native.dump(slot / "response.json", raw)
        with self.assertRaises(ValueError):
            validate_attempt(self.run_dir, "adler32", "sol-1", slot, "rehearse")

    def test_saved_report_requires_original_receipts_before_submission(self):
        from run import check_saved_report
        from suite_worker import bench

        base = self.run_dir / "local-runs" / "example"
        destination = self.run_dir / "report" / "example"
        packet = destination / "evidence" / "adler32"
        packet.mkdir(parents=True)
        config = dict(id="example", mode="fresh", rules_sha256="version", cpu=1, workloads=["adler32"])
        with self.assertRaisesRegex(ValueError, "Use a new ID"):
            check_saved_report(base, destination, config)
        base.mkdir(parents=True)
        native.dump(base / "run-config.json", config)
        attempts = []
        for arm in bench.MODELS:
            receipt = base / "adler32" / "attempts" / arm / "01" / "receipt.json"
            receipt.parent.mkdir(parents=True)
            native.dump(receipt, {"draw": arm})
            attempts.append(dict(draw=arm, attempt=1, receipt_sha256=native.digest(receipt)))
        native.dump(packet / "records.json", {"attempts": attempts})
        native.dump(packet / "manifest.json", dict(config, records_sha256=native.digest(packet / "records.json")))
        check_saved_report(base, destination, config)
        receipt.write_text('{"draw":"different"}')
        with self.assertRaisesRegex(ValueError, "Use a new ID"):
            check_saved_report(base, destination, config)


if __name__ == "__main__":
    unittest.main()
