"""Regression checks for malformed remediation and independent SARIF failures."""

import copy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
from types import MappingProxyType
import unittest

from keyleak.diff import _sarif_to_report, diff_reports
from keyleak.models import Finding, ScanReport, build_coverage
from keyleak.reporting import format_json, format_sarif


REPOSITORY = Path(__file__).resolve().parents[1]


class SarifImportReviewTests(unittest.TestCase):
    def native_report(self, remediation=None):
        return {
            "schema_version": 1,
            "scanner_version": "0.7.0",
            "target": "app.py",
            "scan_mode": "local",
            "findings": [{
                "id": "same-synthetic-id", "detector_id": "synthetic:rule", "type": "synthetic",
                "source": "app.py", "severity": "medium", "confidence": 0.7,
                "evidence": {"source": "app.py", "redacted_value": "[redacted]"},
                "risk_reason": "Synthetic review evidence.", "validation_status": "lead",
                "remediation": "Use the first local fix.", "remediation_v2": remediation,
            }],
        }

    def sarif_report(self, remediation=None):
        # Set the value after a valid export so malformed inputs exercise loading,
        # not the Python constructor or the exporter used to build the fixture.
        sarif = json.loads(format_sarif(ScanReport.from_dict(self.native_report())))
        sarif["runs"][0]["results"][0]["properties"]["remediation_v2"] = remediation
        return sarif

    def run_diff(self, baseline, current):
        return subprocess.run(
            [sys.executable, "-m", "keyleak.cli", "--offline", "diff", str(baseline), str(current), "--json"],
            cwd=REPOSITORY, capture_output=True, text=True, timeout=20,
        )

    def test_native_and_sarif_loads_reject_nonmapping_remediation(self):
        for malformed in (1, 0, True, False, "synthetic-sensitive-card", [], ["not", "a mapping"]):
            for factory, reader in ((self.native_report, ScanReport.from_dict), (self.sarif_report, _sarif_to_report)):
                with self.subTest(value=malformed, reader=reader.__name__):
                    with self.assertRaisesRegex(ValueError, "remediation_v2 must be an object or null"):
                        reader(factory(malformed))

    def test_valid_mapping_and_per_finding_fixes_remain_supported(self):
        card = {
            "what_leaked": "Synthetic marker.", "why_it_matters": "Review the fixture.",
            "fix_steps": ["Apply the first local fix."], "verify_command": "",
        }
        payload = self.native_report(MappingProxyType(card))
        mapping_finding = Finding.from_dict(payload["findings"][0])
        self.assertEqual(mapping_finding.remediation_v2, card)
        self.assertIsInstance(mapping_finding.remediation_v2, dict)

        sarif = self.sarif_report(card)
        first = sarif["runs"][0]["results"][0]
        second = copy.deepcopy(first)
        second["partialFingerprints"]["findingId"] = "second-synthetic-id"
        second["properties"]["remediation"] = "Use the second local fix."
        second["properties"]["remediation_v2"]["fix_steps"] = ["Apply the second local fix."]
        sarif["runs"][0]["results"].append(second)
        restored = _sarif_to_report(sarif)
        reimported = _sarif_to_report(json.loads(format_sarif(restored)))
        self.assertEqual(
            [item.remediation for item in reimported.findings],
            ["Use the first local fix.", "Use the second local fix."],
        )
        self.assertEqual(
            [item.remediation_v2["fix_steps"] for item in reimported.findings],
            [["Apply the first local fix."], ["Apply the second local fix."]],
        )
        self.assertIsNone(_sarif_to_report(self.sarif_report(None)).findings[0].remediation_v2)

    def test_diff_cli_rejects_bad_cards_before_matching_ids_can_hide_them(self):
        marker = "synthetic-sensitive-remediation-field"
        with tempfile.TemporaryDirectory() as temporary:
            baseline = Path(temporary) / "baseline.json"
            current = Path(temporary) / "current.json"
            for factory in (self.native_report, self.sarif_report):
                baseline.write_text(json.dumps(factory(None)), encoding="utf-8")
                for malformed in (1, [], marker):
                    with self.subTest(format=factory.__name__, malformed=malformed):
                        current.write_text(json.dumps(factory(malformed)), encoding="utf-8")
                        result = self.run_diff(baseline, current)
                        self.assertEqual(result.returncode, 1)
                        self.assertEqual(result.stdout, "")
                        self.assertNotIn("Traceback", result.stderr)
                        self.assertNotIn(marker, result.stderr)
                        errors = [line for line in result.stderr.splitlines() if line.startswith("Could not load reports:")]
                        self.assertEqual(len(errors), 1)
                        self.assertLess(len(errors[0]), 120)

    def test_failed_invocation_preserves_original_scope_through_all_report_handoffs(self):
        coverages = (
            None,
            build_coverage("files", 42, 42),
            build_coverage("files", 5, 3, skipped=1, failed=1, reasons=["Synthetic scope limit."]),
        )
        for coverage in coverages:
            with self.subTest(coverage=coverage):
                extra = {} if coverage is None else {"coverage": copy.deepcopy(coverage)}
                source = ScanReport("artifact", "local", [], extra=extra)
                sarif = json.loads(format_sarif(source))
                sarif["runs"][0]["invocations"] = [
                    {"executionSuccessful": True}, {"executionSuccessful": False},
                    {"executionSuccessful": True},
                ]
                imported = _sarif_to_report(sarif)
                native = ScanReport.from_dict(json.loads(format_json(imported)))
                difference = diff_reports(native, native)
                exported = json.loads(format_sarif(difference))
                reimported = _sarif_to_report(exported)
                for report in (imported, native, difference, reimported):
                    self.assertEqual(report.extra.get("coverage"), coverage)
                    self.assertEqual("coverage" in report.extra, coverage is not None)
                    self.assertIs(report.extra["sarif_execution_failed"], True)
                    self.assertEqual(report.coverage_status, "incomplete")
                    self.assertEqual(report.verdict["status"], "REVIEW")
                    self.assertEqual(report.findings, [])
                run = exported["runs"][0]
                self.assertEqual(run["properties"].get("coverage"), coverage)
                self.assertIs(run["properties"]["sarif_execution_failed"], True)
                self.assertFalse(run["invocations"][0]["executionSuccessful"])
                self.assertEqual(source.extra, extra)

    def test_successful_or_unknown_execution_does_not_create_failure(self):
        coverage = build_coverage("files", 42, 42)
        sarif = json.loads(format_sarif(ScanReport("artifact", "local", [], extra={"coverage": coverage})))
        for invocations in ([], [{"executionSuccessful": True}], [{}]):
            with self.subTest(invocations=invocations):
                sarif["runs"][0]["invocations"] = invocations
                report = _sarif_to_report(sarif)
                self.assertNotIn("sarif_execution_failed", report.extra)
                self.assertEqual(report.extra["coverage"], coverage)
                self.assertEqual(report.coverage_status, "complete")
        unknown = ScanReport.from_dict({"findings": [], "sarif_execution_failed": False})
        self.assertEqual(unknown.coverage_status, "unknown")

    def test_failure_marker_requires_boolean_input(self):
        for value in (1, 0, "false", "true", None, [], {}):
            with self.subTest(value=value):
                with self.assertRaisesRegex(ValueError, "sarif_execution_failed must be a boolean"):
                    ScanReport.from_dict({"findings": [], "sarif_execution_failed": value})
                sarif = self.sarif_report()
                sarif["runs"][0]["properties"]["sarif_execution_failed"] = value
                with self.assertRaisesRegex(ValueError, "sarif_execution_failed must be a boolean"):
                    _sarif_to_report(sarif)

    def test_failed_invocation_with_no_findings_still_exits_two_and_keeps_file_counts(self):
        coverage = build_coverage("files", 42, 42)
        sarif = json.loads(format_sarif(ScanReport("artifact", "local", [], extra={"coverage": coverage})))
        sarif["runs"][0]["invocations"] = [{"executionSuccessful": False}]
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "report.sarif"
            path.write_text(json.dumps(sarif), encoding="utf-8")
            result = self.run_diff(path, path)
        self.assertEqual(result.returncode, 2, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report["findings"], [])
        self.assertEqual(report["coverage"], coverage)
        self.assertIs(report["sarif_execution_failed"], True)
        self.assertEqual(report["coverage_status"], "incomplete")
        self.assertEqual(report["verdict"]["status"], "REVIEW")


if __name__ == "__main__":
    unittest.main()
