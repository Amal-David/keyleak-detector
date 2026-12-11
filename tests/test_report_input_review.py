"""CLI regressions for malformed numeric fields in local report files."""

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from keyleak.models import build_coverage


ROOT = Path(__file__).resolve().parents[1]
ERROR = "Could not load reports: unreadable, malformed, or unsupported JSON/SARIF report."


class ReportInputReviewTests(unittest.TestCase):
    def report(self, confidence, *, sarif):
        evidence = {"source": "src/app.js", "redacted_value": "[redacted]"}
        coverage = build_coverage("files", 1, 1)
        if sarif:
            return {
                "version": "2.1.0",
                "runs": [{
                    "tool": {"driver": {"name": "KeyLeak Detector"}},
                    "properties": {"coverage": coverage},
                    "results": [{
                        "ruleId": "review:confidence",
                        "level": "note",
                        "message": {"text": "Synthetic numeric-field review."},
                        "partialFingerprints": {"findingId": "numeric-review"},
                        "properties": {
                            "confidence": confidence, "severity": "low",
                            "source": "src/app.js", "evidence": evidence,
                        },
                    }],
                }],
            }
        return {
            "coverage": coverage,
            "findings": [{
                "id": "numeric-review", "detector_id": "review:confidence",
                "severity": "low", "confidence": confidence,
                "source": "src/app.js", "evidence": evidence,
            }],
        }

    def run_diff(self, payload):
        with tempfile.TemporaryDirectory() as temporary:
            baseline = Path(temporary) / "baseline.json"
            current = Path(temporary) / "current.json"
            baseline.write_text(json.dumps({"findings": []}), encoding="utf-8")
            current.write_text(json.dumps(payload), encoding="utf-8")
            return subprocess.run(
                [sys.executable, "-m", "keyleak.cli", "--offline", "diff",
                 str(baseline), str(current), "--json"],
                cwd=ROOT, capture_output=True, text=True, timeout=20,
            )

    def test_numeric_overflow_returns_bounded_error_for_json_and_sarif(self):
        confidence = 10 ** 400
        for sarif in (False, True):
            with self.subTest(sarif=sarif):
                process = self.run_diff(self.report(confidence, sarif=sarif))
                self.assertEqual(process.returncode, 1, process.stderr)
                self.assertEqual(process.stdout, "")
                self.assertNotIn("Traceback", process.stderr)
                self.assertNotIn(str(confidence), process.stderr)
                errors = [line for line in process.stderr.splitlines()
                          if line.startswith("Could not load reports:")]
                self.assertEqual(errors, [ERROR])

    def test_valid_numeric_confidence_remains_unchanged(self):
        for sarif in (False, True):
            for confidence in (0, 0.875, 1):
                with self.subTest(sarif=sarif, confidence=confidence):
                    process = self.run_diff(self.report(confidence, sarif=sarif))
                    self.assertEqual(process.returncode, 0, process.stderr)
                    findings = json.loads(process.stdout)["findings"]
                    self.assertEqual(len(findings), 1)
                    self.assertEqual(findings[0]["confidence"], confidence)


if __name__ == "__main__":
    unittest.main()
