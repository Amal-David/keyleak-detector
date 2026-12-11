"""Human-readable reports tolerate recorded but malformed database audit metadata."""

import copy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from keyleak.models import ScanReport, build_coverage
from keyleak.reporting import format_html, format_markdown, format_sarif, report_to_text


ROOT = Path(__file__).resolve().parents[1]
RENDERERS = (report_to_text, format_markdown, format_html)


class ReportRenderMetadataTests(unittest.TestCase):
    def report(self, audits):
        return ScanReport("synthetic-report", "local", [], extra={
            "coverage": build_coverage("local files", 1, 1),
            "database_audits": copy.deepcopy(audits),
        })

    def test_malformed_containers_have_bounded_review_explanations(self):
        for audits in (5, None, {}, "", "synthetic-private-metadata"):
            with self.subTest(audits=audits):
                report = self.report(audits)
                original = copy.deepcopy(report.to_dict())
                for render in RENDERERS:
                    output = render(report)
                    self.assertIn("Database audit coverage: malformed metadata; expected a list", output)
                    self.assertNotIn("synthetic-private-metadata", output)
                    self.assertEqual(report.to_dict(), original)
                self.assertEqual(report.coverage_status, "incomplete")
                self.assertEqual(report.verdict["status"], "REVIEW")

    def test_malformed_entries_and_labels_are_visible_without_dropping_valid_records(self):
        audits = [
            {"provider": "fixture", "status": "complete", "message": "Reviewed local metadata."},
            5,
            {"provider": "fixture"},
            {"provider": [], "status": {}, "message": {"private": "synthetic-private-metadata"}},
        ]
        report = self.report(audits)
        original = copy.deepcopy(report.to_dict())
        for render in RENDERERS:
            with self.subTest(renderer=render.__name__):
                output = render(report)
                self.assertIn("Database audit (fixture): complete — Reviewed local metadata.", output)
                self.assertIn("Database audit #2: malformed metadata; expected an audit record.", output)
                self.assertIn("Database audit (fixture): unknown status", output)
                self.assertIn("Database audit (unknown provider): unknown status — details unavailable", output)
                self.assertNotIn("synthetic-private-metadata", output)
                self.assertEqual(report.to_dict(), original)
        self.assertEqual(report.coverage_status, "incomplete")
        self.assertEqual(report.verdict["status"], "REVIEW")

    def test_missing_provider_and_empty_lists_preserve_existing_coverage_semantics(self):
        report = self.report([{"status": "complete", "scope": "Local fixture scope."}])
        for render in RENDERERS:
            output = render(report)
            self.assertIn("Database audit (unknown provider): complete — Local fixture scope.", output)
            self.assertNotIn("Database audit", render(self.report([])))
            without_audits = self.report([])
            del without_audits.extra["database_audits"]
            self.assertNotIn("Database audit", render(without_audits))
        self.assertEqual(report.coverage_status, "complete")
        self.assertEqual(report.verdict["status"], "SAFE_TO_SHIP")
        self.assertEqual(report.to_dict()["database_audits"], [{"status": "complete", "scope": "Local fixture scope."}])

    def test_diff_cli_renders_native_and_sarif_audit_metadata_in_all_human_formats(self):
        cases = (
            (5, "Database audit coverage: malformed metadata", 2),
            ([{"status": "complete"}], "Database audit (unknown provider): complete", 0),
            ([{"provider": "fixture"}], "Database audit (fixture): unknown status", 2),
        )
        with tempfile.TemporaryDirectory() as temporary:
            baseline = Path(temporary) / "baseline.json"
            current = Path(temporary) / "current.json"
            baseline.write_text(json.dumps({"findings": []}), encoding="utf-8")
            for audits, expected, exit_code in cases:
                report = self.report(audits)
                for input_format, encoded in (
                    ("native", json.dumps(report.to_dict())),
                    ("sarif", format_sarif(report)),
                ):
                    current.write_text(encoded, encoding="utf-8")
                    for flag in (None, "--markdown", "--html"):
                        with self.subTest(audits=audits, input_format=input_format, flag=flag):
                            command = [sys.executable, "-m", "keyleak.cli", "--offline", "diff", str(baseline), str(current)]
                            if flag:
                                command.append(flag)
                            result = subprocess.run(command, cwd=ROOT, capture_output=True, text=True, timeout=20)
                            self.assertEqual(result.returncode, exit_code, result.stderr)
                            self.assertIn(expected, result.stdout)
                            self.assertNotIn("Traceback", result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
