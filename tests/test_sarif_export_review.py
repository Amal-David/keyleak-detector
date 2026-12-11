"""Preserve original run scope through local report aggregation and export."""

import copy
import json
import unittest

from keyleak.diff import _sarif_to_report, diff_reports
from keyleak.models import Evidence, Finding, ScanReport, build_coverage
from keyleak.reporting import format_sarif


class SarifExportReviewTests(unittest.TestCase):
    def report(self, target, version, attempted, completed):
        finding = Finding(
            type="Synthetic credential", severity="low", confidence=0.5,
            detector_id="test:report-export", source=f"{target}/config.json",
            evidence=Evidence(source=f"{target}/config.json", redacted_value="[redacted]"),
            risk_reason="Synthetic report evidence.", remediation="Review the local fixture.",
        )
        return ScanReport(
            target, "local", [finding], generated_at="2026-12-11T00:00:00+00:00",
            scanner_version=version, extra={
                "coverage": build_coverage(
                    "local files", attempted, completed, skipped=attempted - completed,
                ),
                "scan_manifest": {"scanner_version": version, "selected_target": target},
                "inventory": {"files": attempted, "max_file_bytes": 1024},
            },
        )

    def assert_metadata_survives_diff_and_reexport(self, *, second_completed):
        originals = [
            self.report("package-a", "0.8.0", 243, 243),
            self.report("package-b", "0.7.0", 12, second_completed),
        ]
        runs = [json.loads(format_sarif(report))["runs"][0] for report in originals]
        imported = _sarif_to_report({"version": "2.1.0", "runs": runs}, target="batch.sarif")
        expected = copy.deepcopy(imported.extra["sarif_run_metadata"])
        difference = diff_reports(imported, imported)
        self.assertEqual(difference.findings, [])
        self.assertEqual(difference.extra["sarif_run_metadata"], expected)

        encoded = json.loads(format_sarif(difference))
        self.assertEqual(encoded["runs"][0]["results"], [])
        self.assertEqual(encoded["runs"][0]["properties"]["sarif_run_metadata"], expected)
        restored = _sarif_to_report(encoded)
        self.assertEqual(restored.extra["sarif_run_metadata"], expected)
        self.assertEqual(restored.extra["coverage"], imported.extra["coverage"])
        self.assertEqual(restored.coverage_status, imported.coverage_status)
        self.assertEqual(restored.findings, [])
        for source, retained in zip(originals, restored.extra["sarif_run_metadata"]):
            self.assertEqual(retained["target"], source.target)
            self.assertEqual(retained["scanner_version"], source.scanner_version)
            self.assertEqual(retained["generated_at"], source.generated_at)
            for field in ("coverage", "scan_manifest", "inventory"):
                self.assertEqual(retained[field], source.extra[field])

    def test_complete_multi_run_scope_survives_zero_finding_diff_and_reexport(self):
        self.assert_metadata_survives_diff_and_reexport(second_completed=12)

    def test_incomplete_multi_run_scope_survives_zero_finding_diff_and_reexport(self):
        self.assert_metadata_survives_diff_and_reexport(second_completed=9)


if __name__ == "__main__":
    unittest.main()
