"""Exercise the persisted deadline independently of a native workload."""

from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from audit_window import limited, run_stages
from suite_worker import native


class Deadline(unittest.TestCase):
    def test_expired_window_preserves_available_stages(self):
        with TemporaryDirectory() as tmp:
            run = Path(tmp)
            for f in (
                "comparison/assessment.json",
                "control-audit/native-summary.json",
                "candidate-audit/native-summary.json",
            ):
                path = run / f
                path.parent.mkdir(exist_ok=True)
                path.write_text("{}")
            stages = [
                (f, ["unreachable-command"], {})
                for f in (
                    "candidate-audit/native-summary.json",
                    "traces/summary.json",
                    "candidate-audit/proof-outcomes.json",
                )
            ]
            with (
                patch("audit_window.time.time_ns", side_effect=[1, 21601 * 10**9, 21601 * 10**9]),
                patch(
                    "audit_window.subprocess.Popen", side_effect=AssertionError("deadline ignored")
                ),
            ):
                run_stages(run, stages)
            self.assertEqual(limited(run), "changed-instruction traces")
            run_stages(run, stages)
            bad = native.load(run / "audit-limit.json")
            bad["at_ns"] = 0
            native.dump(run / "audit-limit.json", bad)
            with self.assertRaisesRegex(ValueError, "invalid audit budget"):
                limited(run)


if __name__ == "__main__":
    unittest.main()
