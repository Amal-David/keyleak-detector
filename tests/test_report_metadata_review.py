"""Validate consumed report metadata before CLI report construction begins."""

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from keyleak.diff import _sarif_to_report, diff_reports
from keyleak.models import ScanReport
from keyleak.reporting import format_json, report_to_text


REPOSITORY = Path(__file__).resolve().parents[1]


class ReportMetadataReviewTests(unittest.TestCase):
    def native_report(self, metadata):
        return {
            "schema_version": 1, "scanner_version": "0.7.0", "target": "app.py",
            "scan_mode": "local", "findings": [], **metadata,
        }

    def sarif_report(self, metadata):
        return {"version": "2.1.0", "runs": [{
            "tool": {"driver": {"name": "KeyLeak Detector", "version": "0.7.0"}},
            "properties": {"schema_version": 1, **metadata}, "results": [],
        }]}

    def readers(self):
        return ((self.native_report, ScanReport.from_dict), (self.sarif_report, _sarif_to_report))

    def run_diff(self, baseline, current, json_output=True):
        return subprocess.run(
            [sys.executable, "-m", "keyleak.cli", "--offline", "diff", str(baseline), str(current)]
            + (["--json"] if json_output else []),
            cwd=REPOSITORY, capture_output=True, text=True, timeout=20,
        )

    def test_native_and_sarif_reject_nonarrays_and_nonstring_pack_members(self):
        malformed = (5, 0, True, False, "leak", "", {}, {"leak": True},
                     [5], [None], [True], [{}], [["leak"]], ["leak", 5])
        for factory, reader in self.readers():
            for packs in malformed:
                with self.subTest(format=factory.__name__, packs=packs):
                    with self.assertRaisesRegex(ValueError, "packs must be an array of strings or null"):
                        reader(factory({"packs": packs}))

    def test_valid_string_lists_and_unrelated_enrichment_remain_unchanged(self):
        enrichment = {"nested": {"retained": [1, True, None]}, "note": "future metadata"}
        for factory, reader in self.readers():
            for packs in ([], ["leak"], ["baas", "future.custom", "leak", "leak"]):
                with self.subTest(format=factory.__name__, packs=packs):
                    report = reader(factory({"packs": packs, "future_enrichment": enrichment}))
                    self.assertEqual(report.extra["packs"], packs)
                    self.assertEqual(report.extra["future_enrichment"], enrichment)
                    restored = ScanReport.from_dict(json.loads(format_json(report)))
                    self.assertEqual(restored.extra["packs"], packs)
                    self.assertEqual(restored.extra["future_enrichment"], enrichment)
                    difference = diff_reports(report, report)
                    self.assertEqual(difference.extra["packs"], packs)
                    self.assertIsInstance(report_to_text(difference), str)

    def test_missing_and_null_packs_keep_existing_empty_findings_fallback(self):
        for factory, reader in self.readers():
            for metadata in ({}, {"packs": None}):
                with self.subTest(format=factory.__name__, metadata=metadata):
                    report = reader(factory(metadata))
                    self.assertEqual("packs" in report.extra, "packs" in metadata)
                    self.assertIsNone(report.extra.get("packs"))
                    difference = diff_reports(report, report)
                    self.assertEqual(difference.extra["packs"], [])
                    self.assertIsInstance(report_to_text(difference), str)

    def test_cli_rejects_bad_packs_in_json_and_text_modes_without_echoing_input(self):
        sensitive_marker = "synthetic-sensitive-pack-metadata"
        with tempfile.TemporaryDirectory() as temporary:
            baseline = Path(temporary) / "baseline.json"
            current = Path(temporary) / "current.json"
            baseline.write_text(json.dumps(self.native_report({})), encoding="utf-8")
            for factory, _ in self.readers():
                for packs in (5, [5], sensitive_marker):
                    current.write_text(json.dumps(factory({"packs": packs})), encoding="utf-8")
                    for json_output in (True, False):
                        with self.subTest(format=factory.__name__, packs=packs, json_output=json_output):
                            result = self.run_diff(baseline, current, json_output)
                            self.assertEqual(result.returncode, 1)
                            self.assertEqual(result.stdout, "")
                            self.assertNotIn("Traceback", result.stderr)
                            self.assertNotIn(sensitive_marker, result.stderr)
                            errors = [line for line in result.stderr.splitlines() if line.startswith("Could not load reports:")]
                            self.assertEqual(len(errors), 1)
                            self.assertLess(len(errors[0]), 120)

    def test_cli_keeps_valid_lists_and_missing_or_null_behavior(self):
        with tempfile.TemporaryDirectory() as temporary:
            baseline = Path(temporary) / "baseline.json"
            current = Path(temporary) / "current.json"
            baseline.write_text(json.dumps(self.native_report({})), encoding="utf-8")
            for factory, _ in self.readers():
                for metadata, expected in (({}, []), ({"packs": None}, []),
                                           ({"packs": ["leak", "future.custom"]}, ["leak", "future.custom"])):
                    with self.subTest(format=factory.__name__, metadata=metadata):
                        current.write_text(json.dumps(factory(metadata)), encoding="utf-8")
                        result = self.run_diff(baseline, current)
                        self.assertEqual(result.returncode, 0, result.stderr)
                        report = json.loads(result.stdout)
                        self.assertEqual(report["packs"], expected)
                        self.assertEqual(report["findings"], [])


if __name__ == "__main__":
    unittest.main()
