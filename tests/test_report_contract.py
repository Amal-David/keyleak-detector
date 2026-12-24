"""Report interoperability checks using local, synthetic evidence only."""

import copy
from contextlib import redirect_stdout
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

from keyleak import __version__
from keyleak.cli import _emit_report, main
from keyleak.diff import _sarif_to_report, diff_reports, load_report
from keyleak.detectors import DETECTORS
from keyleak.fingerprints import FINDING_FINGERPRINT_HMAC_KEY_ENV, finding_fingerprint
from keyleak.models import Evidence, Finding, ScanReport, build_coverage
from keyleak.local_scanner import _split_token_finding, scan_text
from keyleak.redaction import redact_value
from keyleak.reporting import format_json, format_sarif
from keyleak.suppressions import DISABLE_DEFAULTS_ENV, apply_suppressions


FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "reports"


class ReportContractTests(unittest.TestCase):
    def fixture(self, name):
        return json.loads((FIXTURES / name).read_text(encoding="utf-8"))

    def test_legacy_report_upgrades_without_inventing_producer_version(self):
        legacy = self.fixture("legacy.json")
        report = ScanReport.from_dict(legacy)
        output = json.loads(format_json(report))
        self.assertEqual(output["schema_version"], 1)
        self.assertIsNone(output["scanner_version"])
        self.assertEqual(output["coverage_status"], "unknown")
        self.assertEqual(output["findings"][0]["id"], legacy["findings"][0]["id"])
        self.assertEqual(output["generated_at"], legacy["generated_at"])
        self.assertEqual(ScanReport.from_dict(output).to_dict(), output)

    def test_legacy_manifest_version_is_preserved(self):
        payload = self.fixture("legacy.json")
        payload["scan_manifest"] = {"schema_version": 1, "scanner_version": "0.7.0"}
        self.assertEqual(ScanReport.from_dict(payload).scanner_version, "0.7.0")

    def test_current_report_round_trip_preserves_producer_and_extra_fields(self):
        payload = self.fixture("v1-incomplete.json")
        payload["scanner_version"] = "0.8.0-fixture"
        payload["future_enrichment"] = {"retained": True}
        first = ScanReport.from_dict(payload).to_dict()
        second = ScanReport.from_dict(json.loads(json.dumps(first))).to_dict()
        self.assertEqual(second, first)
        self.assertEqual(second["scanner_version"], "0.8.0-fixture")
        self.assertEqual(second["future_enrichment"], {"retained": True})
        self.assertEqual(ScanReport("fixture", "local", []).scanner_version, __version__)

    def test_unknown_or_malformed_versions_are_rejected(self):
        for version in (2, 0, -1, True, "1", None, [], {}):
            with self.subTest(version=version):
                payload = self.fixture("legacy.json")
                payload["schema_version"] = version
                with self.assertRaisesRegex(ValueError, "schema_version"):
                    ScanReport.from_dict(payload)
        for version in (True, 17, [], {}, ""):
            with self.subTest(scanner_version=version):
                with self.assertRaisesRegex(ValueError, "scanner_version"):
                    ScanReport.from_dict({"scanner_version": version})

    def test_coverage_summary_is_derived_not_trusted_from_input(self):
        report = ScanReport.from_dict({"findings": [], "coverage_status": "complete"})
        self.assertEqual(report.to_dict()["coverage_status"], "unknown")
        report.extra["coverage"] = build_coverage("files", 2, 1, skipped=1)
        self.assertEqual(report.to_dict()["coverage_status"], "incomplete")
        self.assertEqual(report.verdict["status"], "REVIEW")
        report.extra["coverage"] = build_coverage("files", 2, 2)
        self.assertEqual(report.to_dict()["coverage_status"], "complete")
        report.extra["coverage"]["attempted"] = "2"
        self.assertEqual(report.to_dict()["coverage_status"], "incomplete")

    def test_audit_and_database_gaps_override_completed_file_coverage(self):
        for extra in (
            {"audit_coverage": {"status": "incomplete", "incomplete_phase_ids": ["local"]}},
            {"audit_coverage": {"status": "complete", "incomplete_phase_ids": ["local"]}},
            {"database_audits": [{"provider": "fixture", "status": "metadata_required"}]},
        ):
            with self.subTest(extra=extra):
                report = ScanReport("fixture", "local", [], extra={
                    "coverage": build_coverage("files", 1, 1), **extra,
                })
                self.assertEqual(report.coverage_status, "incomplete")

    def test_sarif_round_trip_retains_evidence_and_finding_distinctions(self):
        report = ScanReport.from_dict(self.fixture("v1-incomplete.json"))
        sarif = json.loads(format_sarif(report))
        run = sarif["runs"][0]
        self.assertEqual(run["tool"]["driver"]["version"], report.scanner_version)
        self.assertEqual(run["properties"]["schema_version"], 1)
        self.assertFalse(run["invocations"][0]["executionSuccessful"])
        restored = _sarif_to_report(sarif)
        self.assertEqual(restored.scanner_version, report.scanner_version)
        self.assertEqual(restored.generated_at, report.generated_at)
        self.assertEqual(restored.extra["coverage"], report.extra["coverage"])
        self.assertEqual(restored.coverage_status, "incomplete")
        expected_findings = [finding.to_dict() for finding in report.findings]
        for finding in expected_findings:
            finding["evidence"]["snippet"] = ""
        self.assertEqual([finding.to_dict() for finding in restored.findings], expected_findings)
        self.assertEqual(restored.findings[0].severity, "critical")
        self.assertEqual(restored.findings[1].validation_status, "public_by_design")
        self.assertEqual(restored.findings[1].confidence, 0.0)

    def test_no_findings_does_not_hide_failed_or_unknown_sarif_scope(self):
        report = ScanReport("fixture", "local", [], extra={
            "coverage": build_coverage("files", 1, 0, skipped=1),
        })
        sarif = json.loads(format_sarif(report))
        run = sarif["runs"][0]
        self.assertEqual(run["results"], [])
        self.assertFalse(run["invocations"][0]["executionSuccessful"])
        self.assertIn("incomplete", run["invocations"][0]["toolExecutionNotifications"][0]["message"]["text"])
        # A consumer that strips custom properties still sees the failed run.
        del run["properties"]
        self.assertEqual(_sarif_to_report(sarif).verdict["status"], "REVIEW")
        unknown = json.loads(format_sarif(ScanReport.from_dict({"findings": []})))
        self.assertNotIn("invocations", unknown["runs"][0])
        self.assertNotIn("version", unknown["runs"][0]["tool"]["driver"])
        self.assertEqual(_sarif_to_report(unknown).coverage_status, "unknown")
        report.extra["coverage"] = build_coverage("files", 1, 1)
        complete_run = json.loads(format_sarif(report))["runs"][0]
        self.assertTrue(complete_run["invocations"][0]["executionSuccessful"])

    def test_sarif_import_rejects_unknown_keyleak_report_version(self):
        sarif = json.loads(format_sarif(ScanReport("fixture", "local", [])))
        sarif["runs"][0]["properties"]["schema_version"] = 99
        with self.assertRaisesRegex(ValueError, "schema_version"):
            _sarif_to_report(sarif)

    def test_legacy_sarif_uses_defaults_without_claiming_complete_scope(self):
        sarif = {"version": "2.1.0", "runs": [{
            "tool": {"driver": {"name": "Legacy tool", "rules": []}},
            "results": [{"ruleId": "fixture", "level": "error", "message": {"text": "Review."}}],
        }]}
        report = _sarif_to_report(sarif)
        self.assertEqual(report.findings[0].severity, "high")
        self.assertEqual(report.findings[0].validation_status, "lead")
        self.assertIsNone(report.scanner_version)
        self.assertEqual(report.coverage_status, "unknown")

    def test_multiple_sarif_runs_retain_all_findings_and_coverage_gaps(self):
        report = ScanReport.from_dict(self.fixture("v1-incomplete.json"))
        first = json.loads(format_sarif(report))["runs"][0]
        second = copy.deepcopy(first)
        second["tool"]["driver"]["version"] = "0.7.0"
        second["properties"]["scanner_version"] = "0.7.0"
        merged = _sarif_to_report({"runs": [first, second]})
        self.assertEqual(len(merged.findings), 4)
        self.assertEqual(merged.coverage_status, "incomplete")
        self.assertIsNone(merged.scanner_version)
        self.assertEqual(len(merged.extra["sarif_run_metadata"]), 2)

    def test_sarif_evidence_masks_raw_legacy_value_and_omits_context(self):
        synthetic_value = "synthetic-credential-for-report-contract-test"
        finding = Finding(
            type="synthetic", severity="high", confidence=0.8, detector_id="test:synthetic",
            source=f"fixture-{synthetic_value}.txt", evidence=Evidence(
                source="fixture.txt", redacted_value=synthetic_value,
                snippet=f"credential={synthetic_value} contact=person@example.test",
                request_url=f"https://example.test/?api_key={synthetic_value}",
            ), risk_reason="Synthetic evidence.", remediation="Replace the synthetic fixture.",
        )
        encoded = format_sarif(ScanReport("fixture.txt", "local", [finding]))
        self.assertNotIn(synthetic_value, encoded)
        self.assertNotIn("person@example.test", encoded)
        evidence = json.loads(encoded)["runs"][0]["results"][0]["properties"]["evidence"]
        self.assertIn("[redacted]", evidence["redacted_value"])
        self.assertNotIn("snippet", evidence)

    def test_sarif_omits_context_containing_adjacent_credentials(self):
        detector = next(item for item in DETECTORS if item.id == "openai_api_key")
        first = "sk-proj-" + "AbCdEf1234567890GhIjKlMnOpQrStUvWxYz9876543210"
        second = "sk-proj-" + "ZyXwVu9876543210TsRqPoNmLkJiHgFeDcBa0123456789"
        findings = scan_text(
            f'FIRST="{first}"; SECOND="{second}"\n', "synthetic-fixture.py", [detector], run_salt=b"a" * 32,
        )
        self.assertEqual(len(findings), 2)
        encoded = format_sarif(ScanReport("synthetic-fixture.py", "local", findings))
        self.assertNotIn(first, encoded)
        self.assertNotIn(second, encoded)
        for result in json.loads(encoded)["runs"][0]["results"]:
            self.assertNotIn("snippet", result["properties"]["evidence"])

    def test_sarif_does_not_guess_that_unmasked_symbolic_values_are_safe(self):
        report = ScanReport.from_dict(self.fixture("legacy.json"))
        report.findings[0].evidence.redacted_value = "Config.api_key"
        result = json.loads(format_sarif(report))["runs"][0]["results"][0]
        self.assertEqual(result["properties"]["evidence"]["redacted_value"], "[redacted]")

    def test_sarif_keeps_native_source_distinct_from_primary_evidence_location(self):
        finding = _split_token_finding(SimpleNamespace(
            fragment_a=SimpleNamespace(file="part-a.js", line=1),
            fragment_b=SimpleNamespace(file="part-b.js", line=2), prefix="synthetic-prefix",
        ))
        sarif = json.loads(format_sarif(ScanReport("fixtures", "local", [finding])))
        result = sarif["runs"][0]["results"][0]
        self.assertEqual(result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"], "part-a.js")
        self.assertEqual(result["properties"]["source"], "part-a.js+part-b.js")
        restored = _sarif_to_report(sarif).findings[0]
        self.assertEqual(restored.source, finding.source)
        self.assertEqual(restored.evidence.source, finding.evidence.source)
        self.assertEqual(restored.id, finding.id)

    def test_same_rule_findings_preserve_their_own_remediation(self):
        first = ScanReport.from_dict(self.fixture("legacy.json")).findings[0]
        second = copy.deepcopy(first)
        first.remediation = "Replace synthetic fixture A."
        second.remediation = "Replace synthetic fixture B."
        restored = _sarif_to_report(json.loads(format_sarif(ScanReport("fixtures", "local", [first, second]))))
        self.assertEqual([finding.remediation for finding in restored.findings], [first.remediation, second.remediation])

    def test_malformed_and_inconsistent_audit_scope_stays_review_through_round_trips(self):
        for audit in ([], None, {"status": "complete", "incomplete_phase_ids": ["local"]}):
            with self.subTest(audit=audit):
                native = ScanReport("fixture", "audit", [], extra={"audit_coverage": audit})
                restored = _sarif_to_report(json.loads(format_sarif(native)))
                difference = diff_reports(restored, restored)
                for report in (native, ScanReport.from_dict(native.to_dict()), restored, difference):
                    self.assertEqual(report.coverage_status, "incomplete")
                    self.assertEqual(report.verdict["status"], "REVIEW")

    def run_diff_cli(self, baseline, current):
        return subprocess.run(
            [sys.executable, "-m", "keyleak.cli", "--offline", "diff", str(baseline), str(current), "--json"],
            cwd=FIXTURES.parents[1], capture_output=True, text=True, timeout=20,
        )

    def test_diff_cli_rejects_unsupported_or_malformed_reports_without_echoing_input(self):
        synthetic_sensitive_text = "synthetic-sensitive-report-field"
        with tempfile.TemporaryDirectory() as temporary:
            baseline = Path(temporary) / "baseline.json"
            current = Path(temporary) / "current.json"
            baseline.write_text(json.dumps({"findings": []}), encoding="utf-8")
            malformed = self.fixture("legacy.json")
            malformed["findings"][0]["confidence"] = synthetic_sensitive_text
            unsupported_sarif = json.loads(format_sarif(ScanReport("fixture", "local", [])))
            unsupported_sarif["runs"][0]["properties"]["schema_version"] = 99
            for payload in (
                {"schema_version": 99, "note": synthetic_sensitive_text, "findings": []},
                malformed, unsupported_sarif,
            ):
                with self.subTest(payload_type="SARIF" if "runs" in payload else "JSON"):
                    current.write_text(json.dumps(payload), encoding="utf-8")
                    process = self.run_diff_cli(baseline, current)
                    self.assertEqual(process.returncode, 1)
                    self.assertEqual(process.stdout, "")
                    self.assertIn("Could not load reports", process.stderr)
                    self.assertNotIn("Traceback", process.stderr)
                    self.assertNotIn(synthetic_sensitive_text, process.stderr)
                    # --offline also emits its fixed explanatory banner.
                    error_lines = [line for line in process.stderr.splitlines() if line.startswith("Could not load reports:")]
                    self.assertEqual(len(error_lines), 1)
                    self.assertLess(len(error_lines[0]), 120)

    def test_diff_cli_returns_two_for_incomplete_audit_and_zero_for_unknown_legacy(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "report.sarif"
            for audit in ([], {"status": "complete", "incomplete_phase_ids": ["local"]},
                          {"status": "incomplete", "incomplete_phase_ids": ["local"]}):
                with self.subTest(audit=audit):
                    report = ScanReport("fixture", "audit", [], extra={"audit_coverage": audit})
                    path.write_text(format_sarif(report), encoding="utf-8")
                    process = self.run_diff_cli(path, path)
                    self.assertEqual(process.returncode, 2, process.stderr)
                    output = json.loads(process.stdout)
                    self.assertEqual(output["coverage_status"], "incomplete")
                    self.assertEqual(output["verdict"]["status"], "REVIEW")
            path.write_text(json.dumps({"findings": []}), encoding="utf-8")
            process = self.run_diff_cli(path, path)
            self.assertEqual(process.returncode, 0, process.stderr)
            self.assertEqual(json.loads(process.stdout)["coverage_status"], "unknown")

    def test_audit_command_preserves_phase_failure_and_threshold_exit_priority(self):
        incomplete = {"status": "incomplete", "incomplete_phase_ids": ["local"]}
        finding = ScanReport.from_dict(self.fixture("legacy.json")).findings[0]
        for findings, extra, expected in (
            ([], {"audit_coverage": incomplete}, 1),
            ([finding], {"audit_coverage": incomplete}, 2),
            ([], {"audit_coverage": incomplete, "coverage": build_coverage("files", 1, 0, skipped=1)}, 2),
            ([], {"audit_coverage": []}, 1),
            ([], {"audit_coverage": {"status": "complete", "incomplete_phase_ids": []}}, 0),
            ([], {}, 0),
        ):
            with self.subTest(extra=extra, findings=len(findings)):
                report = ScanReport("fixture", "audit", findings, extra=extra)
                output = io.StringIO()
                with mock.patch("keyleak.audit.run_audit", return_value=report), redirect_stdout(output):
                    code = main(["audit", ".", "--json", "--fail-on", "high"])
                self.assertEqual(code, expected)
                self.assertEqual(json.loads(output.getvalue())["coverage_status"], report.coverage_status)

    def test_audit_exit_priority_uses_post_suppression_findings(self):
        original = ScanReport.from_dict(self.fixture("legacy.json"))
        original.extra["audit_coverage"] = {"status": "incomplete", "incomplete_phase_ids": ["local"]}
        suppressed = copy.deepcopy(original)
        suppressed.findings = []
        args = SimpleNamespace(command="audit", json=True, fail_on="high")
        with mock.patch("keyleak.cli.apply_suppressions", return_value=suppressed), redirect_stdout(io.StringIO()):
            self.assertEqual(_emit_report(original, args), 1)

    def test_default_suppressions_preserve_unknown_and_older_producer_versions(self):
        for producer in (None, "0.7.0"):
            with self.subTest(producer=producer):
                payload = self.fixture("legacy.json")
                payload["scanner_version"] = producer
                payload["target"] = "/project"
                payload["findings"][0]["source"] = "/project/fixtures/synthetic.txt"
                original = ScanReport.from_dict(payload)
                with mock.patch.dict(os.environ, {DISABLE_DEFAULTS_ENV: "0"}):
                    filtered = apply_suppressions(original)
                self.assertIsNot(filtered, original)
                self.assertEqual(filtered.findings, [])
                self.assertEqual(filtered.scanner_version, producer)
                self.assertEqual(filtered.generated_at, original.generated_at)

    def test_diff_cli_preserves_producer_version_through_default_suppressions(self):
        with tempfile.TemporaryDirectory() as temporary:
            baseline = Path(temporary) / "baseline.json"
            current = Path(temporary) / "current.json"
            baseline.write_text(json.dumps({"findings": []}), encoding="utf-8")
            for producer in (None, "0.7.0"):
                with self.subTest(producer=producer):
                    payload = self.fixture("legacy.json")
                    payload["scanner_version"] = producer
                    payload["target"] = "/project"
                    payload["findings"][0]["source"] = "/project/fixtures/synthetic.txt"
                    current.write_text(json.dumps(payload), encoding="utf-8")
                    with mock.patch.dict(os.environ, {DISABLE_DEFAULTS_ENV: "0"}):
                        process = self.run_diff_cli(baseline, current)
                    self.assertEqual(process.returncode, 0, process.stderr)
                    output = json.loads(process.stdout)
                    self.assertEqual(output["findings"], [])
                    self.assertEqual(output["scanner_version"], producer)

    def test_keyed_fingerprints_survive_redaction_rotation_without_exporting_key(self):
        synthetic_value = "synthetic-credential-for-stable-identity-test"
        synthetic_hmac_key = "fixture-only-shared-fingerprint-key"
        findings = []
        with mock.patch.dict(os.environ, {FINDING_FINGERPRINT_HMAC_KEY_ENV: synthetic_hmac_key}):
            for line, salt in ((1, b"a" * 32), (9, b"b" * 32)):
                findings.append(Finding(
                    type="synthetic", severity="high", confidence=0.8, detector_id="test:synthetic",
                    source="fixture.txt", evidence=Evidence(
                        source="fixture.txt", line=line, redacted_value=redact_value(synthetic_value, run_salt=salt),
                    ), risk_reason="Synthetic evidence.", remediation="Replace fixture.",
                    fingerprint=finding_fingerprint(
                        detector_id="test:synthetic", source="fixture.txt", raw_value=synthetic_value, line=line,
                    ),
                ))
        self.assertNotEqual(findings[0].id, findings[1].id)
        self.assertEqual(findings[0].fingerprint, findings[1].fingerprint)
        report = ScanReport("fixture", "local", findings)
        output = format_json(report) + format_sarif(report)
        self.assertNotIn(synthetic_value, output)
        self.assertNotIn(synthetic_hmac_key, output)
        self.assertEqual(report.fingerprint_metadata["present"], 2)
        self.assertEqual(_sarif_to_report(json.loads(format_sarif(report))).findings[0].fingerprint, findings[0].fingerprint)

    def test_missing_fingerprint_key_is_explicit_without_unkeyed_fallback(self):
        with mock.patch.dict(os.environ, {}, clear=True), mock.patch("keyleak.fingerprints.logger.warning"):
            fingerprint = finding_fingerprint(detector_id="fixture", source="fixture.txt", raw_value="synthetic-only")
        self.assertEqual(fingerprint, "")
        report = ScanReport.from_dict(self.fixture("legacy.json"))
        self.assertEqual(report.fingerprint_metadata["present"], 0)
        self.assertTrue(report.fingerprint_metadata["key_required"])
        self.assertEqual(report.fingerprint_metadata["finding_id_scope"], "report")
        result = json.loads(format_sarif(report))["runs"][0]["results"][0]
        self.assertNotIn("findingFingerprint", result["partialFingerprints"])

    def test_file_import_and_diff_preserve_incomplete_scope_after_findings_removed(self):
        report = ScanReport.from_dict(self.fixture("v1-incomplete.json"))
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "report.sarif"
            path.write_text(format_sarif(report), encoding="utf-8")
            loaded = load_report(path)
        difference = diff_reports(loaded, loaded)
        self.assertEqual(difference.findings, [])
        self.assertEqual(difference.coverage_status, "incomplete")
        self.assertEqual(difference.verdict["status"], "REVIEW")
        self.assertEqual(difference.scanner_version, report.scanner_version)
        self.assertFalse(json.loads(format_sarif(difference))["runs"][0]["invocations"][0]["executionSuccessful"])


if __name__ == "__main__":
    unittest.main()
