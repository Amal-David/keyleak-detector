import contextlib
import json
import tempfile
import unittest
from argparse import Namespace
from pathlib import Path
from unittest import mock

import keyleak.fingerprints as fingerprints_module
from keyleak.access_control import compare_access_control_urls
from keyleak.cli import _scan_request_payload
from keyleak.diff import diff_reports
from keyleak.extension_bundle import extension_info_js, extension_pattern_payload, extension_patterns_js
from keyleak.fingerprints import finding_fingerprint
from keyleak.local_scanner import _is_generated_file, scan_file, scan_path, scan_text
from keyleak.detectors import DETECTORS, DETECTOR_PACKS, HEATMAP_ROWS, detectors_for_packs, normalize_packs
from keyleak.local_scanner import _is_placeholder
from keyleak.models import Finding, Evidence, ScanReport, finding_from_legacy
from keyleak.redaction import redact_value
from keyleak.reporting import build_report, fail_threshold_met, format_html, format_markdown, format_sarif
from keyleak.suppressions import apply_suppressions, load_suppressions


class ReportingTests(unittest.TestCase):
    @contextlib.contextmanager
    def _fingerprint_key(self, key: str = "unit-test-fingerprint-key"):
        with mock.patch.dict(
            "os.environ",
            {"KEYLEAK_FINDING_FINGERPRINT_KEY": key},
            clear=False,
        ):
            yield

    def test_redacts_long_values(self):
        self.assertEqual(redact_value("sk-proj-abcdefghijklmnopqrstuvwxyz"), "sk-pro...[redacted]...wxyz")

    def test_report_blocks_ship_on_high_findings(self):
        finding = Finding(
            type="openai_api_key",
            severity="critical",
            confidence=0.95,
            detector_id="test:openai_api_key",
            source="fixture",
            evidence=Evidence(source="fixture", redacted_value="sk-pro...[redacted]...wxyz"),
            risk_reason="OpenAI API key exposed.",
            remediation="Rotate the key.",
        )
        report = build_report("https://preview.example.com", [finding], scan_mode="browser")

        self.assertEqual(report.verdict["status"], "BLOCK_SHIP")
        self.assertTrue(fail_threshold_met(report, "high"))
        self.assertIn("sarif", format_sarif(report).lower())
        self.assertEqual(report.to_dict()["profile"], "launch-gate")

    def test_attack_vector_findings_contribute_to_report_summary(self):
        report = build_report(
            "https://preview.example.com",
            [],
            scan_mode="basic",
            attack_vectors={
                "subdomains": [
                    {
                        "host": "preview.example.com",
                        "url": "https://preview.example.com/admin",
                        "findings": [
                            {
                                "type": "exposed_admin",
                                "severity": "high",
                                "details": "Admin panel exposed.",
                            }
                        ],
                    }
                ]
            },
        )

        self.assertEqual(report.summary["total_findings"], 1)
        self.assertEqual(report.summary["high_severity"], 1)
        self.assertEqual(report.verdict["status"], "BLOCK_SHIP")

    def test_retest_command_quotes_local_paths(self):
        report = build_report("/tmp/my repo", [], scan_mode="local")

        self.assertEqual(report.retest_command, "keyleak local '/tmp/my repo'")

    def test_retest_command_matches_scan_mode(self):
        browser_report = build_report("https://preview.example.com", [], scan_mode="browser")
        site_report = build_report("example.com", [], scan_mode="full-site")
        basic_report = build_report("https://preview.example.com", [], scan_mode="basic")

        self.assertEqual(browser_report.retest_command, "keyleak browser-scan https://preview.example.com")
        self.assertEqual(site_report.retest_command, "keyleak site-scan example.com")
        self.assertEqual(basic_report.retest_command, "keyleak scan https://preview.example.com")

    def test_report_round_trips_server_payload(self):
        report = build_report("https://preview.example.com", [], scan_mode="basic")
        payload = report.to_dict()
        payload["generated_at"] = "2026-04-24T00:00:00+00:00"
        payload["future_enrichment"] = {"kept": True}

        restored = ScanReport.from_dict(payload)

        self.assertEqual(restored.generated_at, "2026-04-24T00:00:00+00:00")
        self.assertEqual(restored.to_dict()["future_enrichment"], {"kept": True})

    def test_legacy_finding_preserves_falsy_values(self):
        finding = finding_from_legacy(
            {
                "type": "token",
                "severity": "low",
                "source": "fixture",
                "value": None,
                "match": "real-token-value-abcdefghijklmnopqrstuvwxyz",
                "confidence": 0,
            }
        )

        self.assertEqual(finding.confidence, 0)
        self.assertEqual(finding.evidence.redacted_value, "real-t...[redacted]...wxyz")

    def test_finding_ids_include_location(self):
        first = Finding(
            type="token",
            severity="high",
            confidence=0.9,
            detector_id="test:token",
            source="fixture",
            evidence=Evidence(source="fixture", line=1, redacted_value="token"),
            risk_reason="risk",
            remediation="fix",
        )
        second = Finding(
            type="token",
            severity="high",
            confidence=0.9,
            detector_id="test:token",
            source="fixture",
            evidence=Evidence(source="fixture", line=2, redacted_value="token"),
            risk_reason="risk",
            remediation="fix",
        )

        self.assertNotEqual(first.id, second.id)

    def test_finding_fingerprint_survives_redaction_salt_rotation(self):
        raw_key = "sk-proj-AbCdEf1234567890GhIjKlMnOpQrStUvWxYz9876543210"
        content = f'OPENAI_API_KEY="{raw_key}"\n'
        detector = _detector("openai_api_key")
        with self._fingerprint_key():
            first = scan_text(content, "app.py", [detector], run_salt=b"\x00" * 32)[0]
            second = scan_text(content, "app.py", [detector], run_salt=b"\x11" * 32)[0]

        self.assertNotEqual(first.evidence.redacted_value, second.evidence.redacted_value)
        self.assertNotEqual(first.id, second.id)
        self.assertEqual(first.fingerprint, second.fingerprint)
        self.assertTrue(first.fingerprint.startswith("klfp1_"))
        self.assertNotIn(raw_key, json.dumps(first.to_dict()))

    def test_finding_fingerprint_uses_hmac_when_key_configured(self):
        with self._fingerprint_key():
            first = finding_fingerprint(
                detector_id="test:openai_api_key",
                source="app.py",
                raw_value="sk-proj-secret-value",
                request_url="https://example.com/app.js",
                line=12,
            )
            second = finding_fingerprint(
                detector_id="test:openai_api_key",
                source="app.py",
                raw_value="sk-proj-secret-value",
                request_url="https://example.com/app.js",
                line=12,
            )

        self.assertEqual(first, second)
        self.assertTrue(first.startswith("klfp1_"))
        self.assertNotIn("sk-proj-secret-value", first)

    def test_finding_fingerprint_skips_output_without_key(self):
        with mock.patch.object(fingerprints_module, "_warned_missing_key", False):
            with self.assertLogs("keyleak.fingerprints", level="WARNING") as captured:
                with mock.patch.dict("os.environ", {}, clear=True):
                    fingerprint = finding_fingerprint(
                        detector_id="test:openai_api_key",
                        source="app.py",
                        raw_value="sk-proj-secret-value",
                        request_url="https://example.com/app.js",
                        line=12,
                    )

        self.assertEqual(fingerprint, "")
        self.assertEqual(
            captured.output,
            ["WARNING:keyleak.fingerprints:KEYLEAK_FINDING_FINGERPRINT_KEY is not set; finding fingerprints are disabled."],
        )

    def test_finding_fingerprint_warns_once_without_key(self):
        with mock.patch.object(fingerprints_module, "_warned_missing_key", False):
            with mock.patch.dict("os.environ", {}, clear=True):
                with self.assertLogs("keyleak.fingerprints", level="WARNING") as captured:
                    finding_fingerprint(
                        detector_id="test:openai_api_key",
                        source="app.py",
                        raw_value="sk-proj-secret-value",
                    )
                self.assertEqual(len(captured.output), 1)
                with self.assertNoLogs("keyleak.fingerprints", level="WARNING"):
                    finding_fingerprint(
                        detector_id="test:openai_api_key",
                        source="app.py",
                        raw_value="sk-proj-secret-value",
                    )

    def test_finding_fingerprint_ignores_line_shifts(self):
        with self._fingerprint_key():
            first = finding_fingerprint(
                detector_id="test:openai_api_key",
                source="app.py",
                raw_value="sk-proj-secret-value",
                request_url="https://example.com/app.js",
                line=12,
            )
            second = finding_fingerprint(
                detector_id="test:openai_api_key",
                source="app.py",
                raw_value="sk-proj-secret-value",
                request_url="https://example.com/app.js",
                line=99,
            )

        self.assertEqual(first, second)

    def test_baseline_suppresses_across_redaction_salt_rotation(self):
        raw_key = "sk-proj-AbCdEf1234567890GhIjKlMnOpQrStUvWxYz9876543210"
        content = f'OPENAI_API_KEY="{raw_key}"\n'
        detector = _detector("openai_api_key")
        with self._fingerprint_key():
            baseline_finding = scan_text(content, "app.py", [detector], run_salt=b"\x00" * 32)[0]
            current_finding = scan_text(content, "app.py", [detector], run_salt=b"\x11" * 32)[0]

        current = ScanReport("app.py", "local", [current_finding])
        baseline = {"findings": [baseline_finding.to_dict()]}
        with tempfile.NamedTemporaryFile("w", suffix=".json") as handle:
            json.dump(baseline, handle)
            handle.flush()
            filtered = apply_suppressions(current, baseline_path=handle.name, apply_defaults=False)

        self.assertEqual(filtered.findings, [])
        self.assertEqual(filtered.verdict["status"], "SAFE_TO_SHIP")

    def test_baseline_preserves_legacy_detector_and_source_suppressions(self):
        baseline = {
            "findings": [
                {
                    "id": "baseline-id",
                    "detector_id": "leak.openai_api_key",
                    "type": "openai_api_key",
                    "source": "app.py",
                    "evidence": {"source": "app.py", "line": 1, "redacted_value": "[redacted:11111111]"},
                }
            ]
        }
        current = ScanReport(
            "app.py",
            "local",
            [
                Finding(
                    type="openai_api_key",
                    severity="critical",
                    confidence=0.9,
                    detector_id="leak.openai_api_key",
                    source="app.py",
                    evidence=Evidence(source="app.py", line=99, redacted_value="[redacted:22222222]"),
                    risk_reason="risk",
                    remediation="fix",
                )
            ],
        )
        with tempfile.NamedTemporaryFile("w", suffix=".json") as handle:
            json.dump(baseline, handle)
            handle.flush()
            filtered = apply_suppressions(current, baseline_path=handle.name, apply_defaults=False)

        self.assertEqual(filtered.findings, [])
        self.assertEqual(filtered.verdict["status"], "SAFE_TO_SHIP")

    def test_rules_source_fallback_does_not_create_repo_wide_substring_suppression(self):
        rules = {
            "rules": [
                {
                    "detector_id": "other.detector",
                    "source": "app.py",
                }
            ]
        }
        with tempfile.NamedTemporaryFile("w", suffix=".json") as handle:
            json.dump(rules, handle)
            handle.flush()
            suppressions = load_suppressions(handle.name, baseline_mode=False)

        self.assertEqual(suppressions.source_contains, [])

    def test_diff_reports_uses_fingerprint_across_redaction_salt_rotation(self):
        raw_key = "sk-proj-AbCdEf1234567890GhIjKlMnOpQrStUvWxYz9876543210"
        content = f'OPENAI_API_KEY="{raw_key}"\n'
        detector = _detector("openai_api_key")
        with self._fingerprint_key():
            baseline_finding = scan_text(content, "app.py", [detector], run_salt=b"\x00" * 32)[0]
            current_finding = scan_text(content, "app.py", [detector], run_salt=b"\x11" * 32)[0]

        diff = diff_reports(
            ScanReport("app.py", "local", [baseline_finding]),
            ScanReport("app.py", "local", [current_finding]),
        )

        self.assertEqual(diff.findings, [])

    def test_diff_reports_matches_legacy_ids_against_current_fingerprints(self):
        raw_key = "sk-proj-AbCdEf1234567890GhIjKlMnOpQrStUvWxYz9876543210"
        detector = _detector("openai_api_key")
        with self._fingerprint_key():
            current_finding = scan_text(f'OPENAI_API_KEY="{raw_key}"\n', "app.py", [detector], run_salt=b"\x11" * 32)[0]
        legacy_baseline = Finding.from_dict(
            {
                **current_finding.to_dict(),
                "fingerprint": "",
                "id": "legacy-baseline-id",
            }
        )
        current_finding.id = "legacy-baseline-id"

        diff = diff_reports(
            ScanReport("app.py", "local", [legacy_baseline]),
            ScanReport("app.py", "local", [current_finding]),
        )

        self.assertEqual(diff.findings, [])

    def test_sarif_partial_fingerprints_include_stable_fingerprint(self):
        raw_key = "sk-proj-AbCdEf1234567890GhIjKlMnOpQrStUvWxYz9876543210"
        detector = _detector("openai_api_key")
        with self._fingerprint_key():
            finding = scan_text(f'OPENAI_API_KEY="{raw_key}"\n', "app.py", [detector], run_salt=b"\x00" * 32)[0]
        sarif = json.loads(format_sarif(ScanReport("app.py", "local", [finding])))
        partials = sarif["runs"][0]["results"][0]["partialFingerprints"]

        self.assertEqual(partials["findingFingerprint"], finding.fingerprint)
        self.assertNotIn(raw_key, json.dumps(sarif))


class HtmlReportTests(unittest.TestCase):
    def test_html_report_contains_structure(self):
        findings = [
            Finding(
                type="openai_api_key",
                severity="critical",
                confidence=0.95,
                detector_id="leak:openai_api_key",
                source="fixture.js",
                evidence=Evidence(source="fixture.js", redacted_value="sk-pro...[redacted]...wxyz"),
                risk_reason="OpenAI API key exposed in client bundle.",
                remediation="Rotate the key immediately.",
                validation_status="confirmed",
                category="leak",
            ),
            Finding(
                type="database_url",
                severity="high",
                confidence=0.9,
                detector_id="leak:database_url",
                source=".env",
                evidence=Evidence(source=".env", redacted_value="postgres://...[redacted]...5432/db"),
                risk_reason="Database connection string exposed.",
                remediation="Move to environment variable and rotate credentials.",
                validation_status="lead",
                category="leak",
            ),
            Finding(
                type="wide_open_cors",
                severity="medium",
                confidence=0.7,
                detector_id="baas:wide_open_cors",
                source="response header",
                evidence=Evidence(source="response header", redacted_value="access-control-allow-origin: *"),
                risk_reason="CORS allows any origin.",
                remediation="Restrict CORS to production domain.",
                category="baas",
            ),
            Finding(
                type="select_star_overfetch",
                severity="low",
                confidence=0.55,
                detector_id="baas:select_star_overfetch",
                source="app.js",
                evidence=Evidence(source="app.js", redacted_value='.select("*")'),
                risk_reason="Fetching all columns leaks schema.",
                remediation="Use explicit column lists.",
                category="baas",
            ),
        ]
        report = build_report(
            "https://preview.example.com",
            findings,
            scan_mode="browser",
            packs=["leak", "baas"],
        )
        output = format_html(report)

        self.assertIn("<!DOCTYPE html>", output)
        self.assertIn("preview.example.com", output)
        self.assertIn("Block Ship", output)
        self.assertIn("CRITICAL", output)
        self.assertIn("openai_api_key", output)
        self.assertIn("database_url", output)
        self.assertIn("wide_open_cors", output)
        self.assertIn("select_star_overfetch", output)
        self.assertIn("confirmed", output)
        self.assertIn("leak, baas", output)
        self.assertIn("browser", output)

    def test_html_distinguishes_static_validated_from_active_confirmed(self):
        findings = [
            Finding(
                type="active_secret",
                severity="critical",
                confidence=0.95,
                detector_id="leak:active_secret",
                source="bundle.js",
                evidence=Evidence(source="bundle.js", redacted_value="[redacted:11111111]"),
                risk_reason="Actively confirmed secret.",
                remediation="Rotate the key.",
                validation_status="confirmed",
                category="leak",
            ),
            Finding(
                type="static_secret",
                severity="high",
                confidence=0.9,
                detector_id="leak:static_secret",
                source="bundle.js",
                evidence=Evidence(source="bundle.js", redacted_value="[redacted:22222222]"),
                risk_reason="Static detector match.",
                remediation="Review and rotate if live.",
                validation_status="validated",
                category="leak",
            ),
        ]
        output = format_html(build_report("https://preview.example.com", findings, scan_mode="browser"))

        self.assertEqual(output.count('class="badge-confirmed">confirmed</span>'), 1)
        self.assertIn('class="badge-validated">validated</span>', output)

    def test_html_report_escapes_dynamic_content(self):
        finding = Finding(
            type="xss_test",
            severity="high",
            confidence=0.9,
            detector_id="test:xss_test",
            source="fixture",
            evidence=Evidence(source="fixture", redacted_value='<script>alert("xss")</script>'),
            risk_reason='Risk with <b>bold</b> & "quotes".',
            remediation="Sanitize <input> tags.",
        )
        report = build_report("<script>evil</script>", [finding], scan_mode="browser")
        output = format_html(report)

        # Raw angle brackets from dynamic content must be escaped
        self.assertNotIn("<script>alert", output)
        self.assertNotIn("<script>evil", output)
        self.assertIn("&lt;script&gt;alert", output)
        self.assertIn("&lt;script&gt;evil", output)

    def test_structured_remediation_renders_escaped_html_and_sarif_with_legacy_fallback(self):
        structured = Finding(
            type="structured_fix",
            severity="high",
            confidence=0.9,
            detector_id="test:structured_fix",
            source="fixture",
            evidence=Evidence(source="fixture", redacted_value="[redacted]"),
            risk_reason="Review the exposure.",
            remediation="Legacy fix text.",
            remediation_v2={
                "what_leaked": "Token <script>",
                "why_it_matters": "Attacker's access & data.",
                "fix_steps": ["Rotate <key> & revoke it."],
                "verify_command": "keyleak verify --target <prod>",
            },
        )
        legacy = Finding(
            type="legacy_fix",
            severity="medium",
            confidence=0.7,
            detector_id="test:legacy_fix",
            source="fixture",
            evidence=Evidence(source="fixture", redacted_value="[redacted]"),
            risk_reason="Review the finding.",
            remediation="Keep <input> safe.",
        )
        malformed = ScanReport.from_dict({
            "target": "fixture",
            "scan_mode": "local",
            "findings": [{
                "type": "malformed_fix",
                "severity": "medium",
                "confidence": 0.7,
                "detector_id": "test:malformed_fix",
                "source": "fixture",
                "evidence": {"source": "fixture", "redacted_value": "[redacted]"},
                "risk_reason": "Review the malformed remediation.",
                "remediation": "Use the legacy fallback.",
                "remediation_v2": {
                    "what_leaked": "Ignored structured value.",
                    "why_it_matters": "This context is valid, but the steps are not.",
                    "fix_steps": "Rotate the token.",
                },
            }],
        }).findings[0]
        structured_same_rule = Finding(
            type="structured_fix_other",
            severity="high",
            confidence=0.9,
            detector_id="test:structured_fix",
            source="other.js",
            evidence=Evidence(source="other.js", redacted_value="[redacted]"),
            risk_reason="Second finding with shared rule.",
            remediation="Second finding legacy text.",
            remediation_v2={
                "what_leaked": "Different leaked value.",
                "why_it_matters": "Different impact.",
                "fix_steps": ["Different fix."],
            },
        )
        report = build_report("fixture", [structured, structured_same_rule, legacy, malformed])

        html_output = format_html(report)
        self.assertIn("What leaked: Token &lt;script&gt;", html_output)
        self.assertIn("Attacker&#x27;s access &amp; data.", html_output)
        self.assertIn("Rotate &lt;key&gt; &amp; revoke it.", html_output)
        self.assertIn("keyleak verify --target &lt;prod&gt;", html_output)
        self.assertIn("Fix: <code>Keep &lt;input&gt; safe.</code>", html_output)
        self.assertIn("Fix: <code>Use the legacy fallback.</code>", html_output)
        self.assertNotIn("This context is valid, but the steps are not.", html_output)
        self.assertNotIn("Rotate the token.", html_output)
        self.assertNotIn("<script>", html_output)

        markdown_output = format_markdown(report)
        self.assertIn("- Fix: Use the legacy fallback.", markdown_output)
        self.assertNotIn("Ignored structured value.", markdown_output)
        self.assertNotIn("This context is valid, but the steps are not.", markdown_output)
        self.assertNotIn("Rotate the token.", markdown_output)

        sarif = json.loads(format_sarif(report))
        rules = {rule["id"]: rule for rule in sarif["runs"][0]["tool"]["driver"]["rules"]}
        structured_rule = rules["test:structured_fix"]
        self.assertEqual(structured_rule["help"]["text"], "Legacy fix text.")
        self.assertNotIn("remediation_v2", structured_rule["properties"])
        results = {result["message"]["text"]: result for result in sarif["runs"][0]["results"]}
        self.assertEqual(
            results["Review the exposure."]["properties"]["remediation_v2"]["what_leaked"],
            "Token <script>",
        )
        self.assertEqual(
            results["Second finding with shared rule."]["properties"]["remediation_v2"]["what_leaked"],
            "Different leaked value.",
        )
        malformed_properties = results["Review the malformed remediation."]["properties"]
        self.assertEqual(malformed_properties["category"], "")
        self.assertNotIn("remediation_v2", malformed_properties)
        self.assertEqual(
            results["Review the exposure."]["properties"]["remediation_v2"]["fix_steps"],
            ["Rotate <key> & revoke it."],
        )
        self.assertEqual(rules["test:legacy_fix"]["help"]["text"], "Keep <input> safe.")
        self.assertEqual(rules["test:malformed_fix"]["help"]["text"], "Use the legacy fallback.")

    def test_html_safe_verdict(self):
        report = build_report("https://safe.example.com", [], scan_mode="local")
        output = format_html(report)

        self.assertIn("<!DOCTYPE html>", output)
        self.assertIn("Safe to Ship", output)
        self.assertIn("safe.example.com", output)
        self.assertIn("No findings detected.", output)

    def test_html_review_verdict(self):
        finding = Finding(
            type="minor_issue",
            severity="medium",
            confidence=0.7,
            detector_id="test:minor_issue",
            source="fixture",
            evidence=Evidence(source="fixture", redacted_value="medium-value"),
            risk_reason="Needs review.",
            remediation="Review and fix.",
        )
        report = build_report("https://review.example.com", [finding], scan_mode="browser")
        output = format_html(report)

        self.assertIn("Review", output)
        self.assertIn("verdict review", output)


class LocalScannerTests(unittest.TestCase):
    def test_scan_path_does_not_follow_file_symlinks(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "root"
            outside = Path(tmp) / "outside.env"
            root.mkdir()
            outside.write_text(
                "OPENAI_API_KEY=sk-proj-ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890\n",
                encoding="utf-8",
            )
            (direct_finding,) = scan_path(
                str(outside),
                profile="launch-gate",
            ).findings
            self.assertEqual(direct_finding.type, "openai_api_key")
            (root / "linked.env").symlink_to(outside)

            report = scan_path(str(root), profile="launch-gate")

        self.assertFalse(report.findings)

    def test_scan_path_rejects_a_direct_symlink_target(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            outside = root / "outside.env"
            outside.write_text(
                "OPENAI_API_KEY=sk-proj-ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890\n",
                encoding="utf-8",
            )
            linked = root / "linked.env"
            linked.symlink_to(outside)

            with self.assertRaisesRegex(ValueError, "symlink"):
                scan_path(str(linked), profile="launch-gate")

    def test_vulnerable_fixture_produces_actionable_report(self):
        report = scan_path("keyleak/fixtures/vulnerable-demo")
        finding_types = [finding.type for finding in report.findings]

        self.assertEqual(report.verdict["status"], "BLOCK_SHIP")
        self.assertIn("openai_api_key", finding_types)
        self.assertIn("database_url", finding_types)
        self.assertIn("openrouter_api_key", finding_types)
        self.assertIn("mcp_config_secret", finding_types)
        self.assertIn("graphql_introspection_hint", finding_types)
        self.assertIn("hidden_prompt_injection", finding_types)
        self.assertIn("source_map_reference", finding_types)
        openai_sources = [finding.source for finding in report.findings if finding.type == "openai_api_key"]
        self.assertFalse(any(source.endswith("app.js.map") for source in openai_sources))
        # Wave 1.4 introduced HMAC-tagged redaction (`[redacted:abc12345]`)
        # alongside the legacy prefix/suffix form (`...[redacted]...`). Both
        # contain the literal `[redacted` substring; that's the canonical
        # redaction marker.
        self.assertTrue(all("[redacted" in finding.evidence.redacted_value for finding in report.findings))

    def test_baseline_suppresses_known_findings(self):
        report = scan_path("keyleak/fixtures/vulnerable-demo")
        baseline = {"findings": [finding.to_dict() for finding in report.findings]}

        with tempfile.NamedTemporaryFile("w", suffix=".json") as handle:
            json.dump(baseline, handle)
            handle.flush()
            filtered = apply_suppressions(report, baseline_path=handle.name)

        self.assertEqual(filtered.verdict["status"], "SAFE_TO_SHIP")
        self.assertEqual(filtered.findings, [])

    def test_placeholder_filter_does_not_drop_stripe_test_keys(self):
        self.assertFalse(_is_placeholder("sk_test_4eC39HqLyjWDarjtT1zdp7dc"))
        self.assertTrue(_is_placeholder("test-placeholder-value"))

    def test_graphql_type_hint_is_not_filtered_as_short_placeholder(self):
        detector = _detector("graphql_introspection_hint")
        with tempfile.NamedTemporaryFile("w", suffix=".html") as handle:
            handle.write("query { __type(name: \"User\") { name } }")
            handle.flush()

            findings = scan_file(Path(handle.name), [detector])

        self.assertEqual([finding.type for finding in findings], ["graphql_introspection_hint"])

    def test_unknown_allowlist_prefix_fails_loudly(self):
        with tempfile.NamedTemporaryFile("w") as handle:
            handle.write("detctor:local:openai_api_key\n")
            handle.flush()

            with self.assertRaises(ValueError):
                load_suppressions(handle.name)


class DetectorTests(unittest.TestCase):
    def test_heatmap_rows_have_pack_coverage(self):
        detector_types = {detector.result_type for detector in DETECTORS}
        detector_packs = {detector.pack for detector in DETECTORS}

        for heatmap_type, pack in HEATMAP_ROWS.items():
            self.assertIn(pack, DETECTOR_PACKS)
            self.assertIn(pack, detector_packs)
            self.assertIn(heatmap_type, detector_types)

    def test_detector_metadata_is_pack_aware(self):
        for detector in DETECTORS:
            self.assertIn(detector.pack, DETECTOR_PACKS)
            self.assertTrue(detector.canonical_id.startswith(f"{detector.pack}."))
            self.assertTrue(detector.result_type)
            self.assertTrue(detector.description)
            self.assertTrue(detector.remediation)
            self.assertIn(detector.validation_status, {"lead", "validated", "suppressed", "not_applicable", "public_by_design"})

    def test_keys_meant_for_browsers_are_labeled_public_by_design(self):
        """A key the provider intends to ship to browsers must not read as a leaked secret."""
        import base64

        def jwt(role):
            def part(data):
                return base64.urlsafe_b64encode(json.dumps(data).encode()).rstrip(b"=").decode()
            return f"{part({'alg': 'HS256'})}.{part({'iss': 'supabase', 'role': role})}.{'s' * 43}"

        google_key = "AIza" + "b1C" * 11 + "dE"
        other_key = "AIza" + "z9Y" * 11 + "xW"
        firebase_config = f'const firebaseConfig = {{ apiKey: "{google_key}", authDomain: "x.firebaseapp.com" }};'
        public = {
            "firebase config": f'const firebaseConfig = {{ apiKey: "{google_key}", authDomain: "x.firebaseapp.com" }};',
            "maps script": f'<script src="https://maps.googleapis.com/maps/api/js?libraries=places&amp;key={google_key}"></script>',
            "firebase config after an unrelated use": f'init({{ apiKey: "{google_key}" }});' + " " * 900 + firebase_config,
            "supabase anon": f'const supabaseKey = "{jwt("anon")}";',
            "supabase anon as bearer": f'headers: {{ Authorization: "Bearer {jwt("anon")}" }}',
        }
        secret = {
            "bare google key": f"GEMINI_KEY={google_key}",
            "gemini sdk call": f'new GoogleGenerativeAI({{ apiKey: "{google_key}" }})',
            "maps url with another parameter": f'src="https://maps.googleapis.com/maps/api/js?notkey={google_key}"',
            "maps host inside a path": f'src="https://assets.example.org/maps.googleapis.com/maps/api/js?key={google_key}"',
            "maps key only in the fragment": f'src="https://maps.googleapis.com/maps/api/js?callback=init#&key={google_key}"',
            "firebase word only in a string value": f'new GoogleGenerativeAI({{ apiKey: "{google_key}", note: "storageBucket" }})',
            "quoted brace before a separate config": (
                f'function boot(){{new GoogleGenerativeAI({{apiKey: "{google_key}",note:"{{"}});'
                'const config={authDomain:"x.firebaseapp.com"};}'
            ),
            "supabase service role": f'const supabaseKey = "{jwt("service_role")}";',
        }

        for name, content in public.items():
            with self.subTest(name):
                findings = scan_text(content, "app.js", DETECTORS)
                self.assertTrue(findings)
                self.assertEqual({(f.severity, f.validation_status) for f in findings}, {("low", "public_by_design")})
        for name, content in secret.items():
            with self.subTest(name):
                findings = scan_text(content, "app.js", DETECTORS)
                self.assertTrue(findings)
                self.assertNotIn("public_by_design", {f.validation_status for f in findings})
                self.assertNotIn("low", {f.severity for f in findings})

        beside = scan_text(f'{firebase_config} new GoogleGenerativeAI({{ apiKey: "{other_key}" }})', "app.js", DETECTORS)
        statuses = {f.evidence.redacted_value: f.validation_status for f in beside if f.type == "gemini_api_key"}
        self.assertEqual(sorted(statuses.values()), ["public_by_design", "validated"])
        self.assertNotIn("low", {f.severity for f in beside if f.validation_status != "public_by_design"})

        from keyleak.browser_scanner import _to_finding
        in_page = {"detector_id": "leak.gemini_api_key", "type": "gemini_api_key", "severity": "critical", "source": "document"}
        proven = _to_finding({**in_page, "value": google_key, "context": firebase_config}, "https://app.example")
        unproven = _to_finding({**in_page, "value": google_key, "context": f"key={google_key}"}, "https://app.example")
        self.assertEqual((proven.severity, proven.validation_status), ("low", "public_by_design"))
        self.assertEqual((unproven.severity, unproven.validation_status), ("critical", "lead"))
        publishable = _to_finding(
            {"detector_id": "baas.supabase_publishable_key", "severity": "low", "value": "sb_publishable_" + "a" * 24},
            "https://app.example",
        )
        self.assertEqual(publishable.validation_status, "public_by_design")
        self.assertIn("Public by design", publishable.risk_reason)

        report = build_report("app.js", scan_text(public["supabase anon"], "app.js", DETECTORS), scan_mode="local")
        self.assertEqual(report.verdict["status"], "SAFE_TO_SHIP")
        self.assertIn("- Exposure: public by design", format_markdown(report))

    def test_private_key_detector_matches_pkcs8(self):
        detector = _detector("private_key")
        content = "-----BEGIN PRIVATE KEY-----\nabc123\n-----END PRIVATE KEY-----"

        self.assertIsNotNone(detector.compile().search(content))

    def test_source_map_detector_is_bounded_per_reference(self):
        detector = _detector("source_map_reference")
        content = "sourceMappingURL=a.js.map\nmiddle\nsourceMappingURL=b.js.map"
        matches = [match.group(0) for match in detector.compile().finditer(content)]

        self.assertEqual(matches, ["sourceMappingURL=a.js.map", "sourceMappingURL=b.js.map"])

    def test_docker_category_selects_secret_detectors(self):
        docker_detectors = {detector.id for detector in DETECTORS if "docker" in detector.categories}

        self.assertIn("openai_api_key", docker_detectors)

    def test_secret_in_logs_detector_matches_real_sensitive_log_terms(self):
        detector = _detector("secret_in_logs_lead")
        content = """
logger.info("auth token: %s", token)
console.log("api_key", apiKey)
print("password", password)
"""

        findings = scan_text(content, "app.py", [detector])

        self.assertEqual([finding.type for finding in findings], ["secret_in_logs"] * 3)

    def test_secret_in_logs_detector_ignores_detector_bookkeeping_names(self):
        detector = _detector("secret_in_logs_lead")
        content = """
logger.info(f"Successfully loaded {loaded_pattern_count} detection patterns")
SECRET_PATTERNS = CUSTOM_SECRET_PATTERNS
print(f"GitLeaks: {len(gitleaks_patterns)} patterns")
secrets_db = SecretsPatternsDB()
"""

        findings = scan_text(content, "pattern_importer.py", [detector])

        self.assertEqual(findings, [])

    def test_mcp_config_detector_does_not_bridge_lines(self):
        detector = _detector("mcp_config_secret")
        unrelated_lines = "server configuration\nTOKEN=abcdefghijklmnopqrstuvwx1234567890"
        same_line = "mcp server token=abcdefghijklmnopqrstuvwx1234567890"

        self.assertIsNone(detector.compile().search(unrelated_lines))
        self.assertIsNotNone(detector.compile().search(same_line))

    def test_extension_bundle_includes_launch_gate_detectors(self):
        payload = extension_pattern_payload()
        detector_ids = {detector["id"] for detector in payload}
        detector_packs = {detector["pack"] for detector in payload}

        self.assertNotIn("mcp_config_secret", detector_ids)
        self.assertNotIn("sql_injection_lead", detector_ids)
        self.assertIn("graphql_introspection_hint", detector_ids)
        self.assertIn("hidden_prompt_injection", detector_ids)
        self.assertIn("source_map_reference", detector_ids)
        self.assertIn("openrouter_api_key", detector_ids)
        self.assertIn("xss_sink_lead", detector_ids)
        self.assertIn("idor_direct_object_lead", detector_ids)
        self.assertEqual({"leak", "appsec", "access-control", "baas"}, detector_packs)
        self.assertTrue(all("remediation" in detector for detector in payload))
        self.assertTrue(all("detector_id" in detector for detector in payload))

    def test_extension_bundle_is_generated_from_core_registry(self):
        bundle = extension_patterns_js()

        self.assertIn("Source of truth: keyleak.detectors.DETECTORS", bundle)
        self.assertIn("PATTERN_DEFINITIONS", bundle)
        self.assertNotIn("mcp_config_secret", bundle)
        self.assertNotIn("sql_injection_lead", bundle)
        self.assertIn("openai_api_key", bundle)
        for name, rendered in (("patterns.js", bundle), ("detector-info.js", extension_info_js())):
            self.assertEqual(Path("extension/lib", name).read_text(encoding="utf-8"), rendered,
                             "Run python3 scripts/generate_extension_patterns.py")

    def test_generated_extension_detector_metadata_is_skipped_by_local_scan(self):
        self.assertTrue(_is_generated_file(Path("extension/lib/detector-info.js")))
        self.assertTrue(_is_generated_file(Path("extension/lib/patterns.js")))

    def test_extension_bundle_excludes_repo_only_packs_by_default(self):
        payload = extension_pattern_payload()
        detector_ids = {detector["id"] for detector in payload}

        self.assertNotIn("n_plus_one_query_lead", detector_ids)
        self.assertNotIn("missing_test_lead", detector_ids)

    def test_profile_pack_defaults(self):
        self.assertEqual(normalize_packs(None, profile="launch-gate"), ("leak",))
        self.assertEqual(normalize_packs(None, profile="full"), tuple(DETECTOR_PACKS.keys()))
        self.assertEqual(
            normalize_packs(None, profile="launch-gate", surface="extension"),
            ("leak", "appsec", "access-control", "baas"),
        )

    def test_full_pack_local_scan_finds_heatmap_leads(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app.js").write_text(
                """
const query = `SELECT * FROM users WHERE id=${userId}`;
element.innerHTML = location.hash;
const requireAuth = false;
app.get('/users/123456', handler);
// TODO add tenant ownership check
for (const user of users) { db.query("SELECT * FROM orders WHERE user_id=" + user.id); }
for (let i = 0; i <= items.length; i++) {}
const parsed = new Date(input);
test.skip("missing coverage", () => {});
debugger;
// stale documentation: old auth model
""",
                encoding="utf-8",
            )
            (root / ".env").write_text("NODE_ENV=development\nVERIFY_SSL=false\n", encoding="utf-8")

            report = scan_path(str(root), profile="full")

        finding_types = {finding.type for finding in report.findings}
        self.assertIn("sql_injection", finding_types)
        self.assertIn("xss", finding_types)
        self.assertIn("auth_bypass", finding_types)
        self.assertIn("idor", finding_types)
        self.assertIn("missing_tenant_check", finding_types)
        self.assertIn("n_plus_one_query", finding_types)
        self.assertIn("off_by_one", finding_types)
        self.assertIn("timezone_date_bug", finding_types)
        self.assertIn("env_config_bug", finding_types)
        self.assertIn("test_missing", finding_types)
        self.assertIn("dead_code", finding_types)
        self.assertIn("stale_doc", finding_types)
        self.assertIn("correctness", report.to_dict()["packs"])
        self.assertEqual(
            {finding.validation_status for finding in report.findings if finding.category != "leak"},
            {"lead"},
        )

    def test_extension_service_worker_handles_extension_page_tab_ids(self):
        source = Path("extension/service-worker.js").read_text(encoding="utf-8")

        self.assertIn("Number.isInteger(message.tabId)", source)
        self.assertNotIn("if (!tabId) return;", source)

    def test_web_ui_uses_redacted_finding_values(self):
        source = Path("static/js/main.js").read_text(encoding="utf-8")

        self.assertIn("const redactedValue", source)
        self.assertNotIn("finding.value || finding.match", source)


class CliTests(unittest.TestCase):
    def test_authenticated_profile_without_credentials_uses_no_auth_mode(self):
        payload = _scan_request_payload(
            Namespace(
                url="https://preview.example.com",
                profile="authenticated",
                bearer="",
                cookie="",
            )
        )

        self.assertEqual(payload["scan_mode"], "extensive")
        self.assertEqual(payload["auth_config"]["mode"], "none")
        self.assertEqual(payload["launch_profile"], "launch-gate")
        self.assertEqual(tuple(payload["packs"]), ("leak",))

    def test_scan_payload_auth_mode_matches_supplied_credentials(self):
        payload = _scan_request_payload(
            Namespace(
                url="https://preview.example.com",
                profile="browser",
                bearer=" token ",
                cookie=" session=abc ",
                launch_profile="bug-bounty",
                packs="appsec,access-control",
            )
        )

        self.assertEqual(payload["scan_mode"], "extensive")
        self.assertEqual(payload["auth_config"]["mode"], "both")
        self.assertEqual(payload["auth_config"]["bearer_token"], "token")
        self.assertEqual(payload["auth_config"]["cookie"], "session=abc")
        self.assertEqual(tuple(payload["packs"]), ("appsec", "access-control"))

    def test_scan_payload_includes_second_user_auth_when_supplied(self):
        payload = _scan_request_payload(
            Namespace(
                url="https://preview.example.com/users/123456",
                profile="authenticated",
                bearer=" user-a-token ",
                cookie="",
                bearer_b=" user-b-token ",
                cookie_b="",
                launch_profile="bug-bounty",
                packs="access-control",
            )
        )

        self.assertEqual(payload["comparison_auth_config"]["mode"], "bearer")
        self.assertEqual(payload["comparison_auth_config"]["bearer_token"], "user-b-token")


class AccessControlComparisonTests(unittest.TestCase):
    def test_two_user_comparison_validates_same_object_access(self):
        class Response:
            status_code = 200
            text = '{"id":123456,"email":"redacted@example.com"}'

        calls = []

        def fake_fetch(url, **kwargs):
            calls.append((url, kwargs["headers"].get("Authorization", "")))
            return Response()

        findings = compare_access_control_urls(
            ["https://preview.example.com/users/123456"],
            {"bearer_token": "user-a-token"},
            {"bearer_token": "user-b-token"},
            fetch=fake_fetch,
        )

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].type, "idor")
        self.assertEqual(findings[0].category, "access-control")
        self.assertEqual(findings[0].validation_status, "validated")
        self.assertEqual(calls[0][1], "Bearer user-a-token")
        self.assertEqual(calls[1][1], "Bearer user-b-token")

    def test_two_user_comparison_ignores_rejected_second_user(self):
        class Response:
            def __init__(self, status_code):
                self.status_code = status_code
                self.text = "{}"

        statuses = [200, 403]

        def fake_fetch(_url, **_kwargs):
            return Response(statuses.pop(0))

        findings = compare_access_control_urls(
            ["https://preview.example.com/users/123456"],
            {"bearer_token": "user-a-token"},
            {"bearer_token": "user-b-token"},
            fetch=fake_fetch,
        )

        self.assertEqual(findings, [])


def _detector(detector_id):
    for detector in DETECTORS:
        if detector.id == detector_id:
            return detector
    raise AssertionError(f"missing detector {detector_id}")


class VerdictHonestyTests(unittest.TestCase):
    """Audit W10: the verdict reason must not claim a 'high-confidence' gate it
    doesn't enforce; it should report confirmed-vs-lead counts truthfully."""

    def _report(self, *specs):
        findings = [
            Finding(type="t", severity=sev, confidence=0.8, detector_id="d", source="s",
                    evidence=Evidence(source="s"), risk_reason="r", remediation="m",
                    validation_status=vs)
            for sev, vs in specs
        ]
        return ScanReport("t", "browser", findings)

    def test_reason_drops_false_high_confidence_claim(self):
        reason = self._report(("high", "lead")).verdict["reason"]
        self.assertNotIn("high-confidence", reason)
        self.assertIn("verify", reason.lower())

    def test_static_validated_is_not_reported_as_actively_confirmed(self):
        # Gate B3-MF1: the static detector default 'validated' must NOT read as
        # active confirmation — only a live probe ('confirmed') does.
        reason = self._report(("high", "validated")).verdict["reason"]
        self.assertNotIn("confirmed", reason)
        self.assertIn("static", reason.lower())

    def test_reason_reports_active_confirmation_separately(self):
        reason = self._report(("critical", "confirmed"), ("high", "validated")).verdict["reason"]
        self.assertIn("confirmed by active probe", reason)
        self.assertIn("static", reason.lower())

    def test_still_blocks_on_severity_regardless_of_confidence(self):
        # A leaked secret (a static detection) must still BLOCK — severity is the gate.
        self.assertEqual(self._report(("high", "validated")).verdict["status"], "BLOCK_SHIP")


class PrivacyChokepointTests(unittest.TestCase):
    """Audit W7: PII scrubbing must apply to every scan mode, not just local
    files. A browser/BaaS-style Finding built directly (never through
    local_scanner) must still be scrubbed when it flows through build_report.
    """

    def _browser_finding(self, snippet, redacted_value="AKIA...[redacted]...wxyz"):
        return Finding(
            type="aws_access_key",
            severity="high",
            confidence=0.9,
            detector_id="leak.aws_access_key",
            source="https://app.example.com/main.js",
            evidence=Evidence(
                source="https://app.example.com/main.js",
                snippet=snippet,
                redacted_value=redacted_value,
            ),
            risk_reason="x",
            remediation="y",
        )

    def test_build_report_scrubs_pii_from_live_findings(self):
        snippet = "owner=jane.doe@example.com phone=+1 555-123-4567 key=AKIA...[redacted]...wxyz"
        report = build_report("https://app.example.com", [self._browser_finding(snippet)], scan_mode="browser")
        out = report.findings[0].evidence.snippet
        self.assertNotIn("jane.doe@example.com", out)
        self.assertNotIn("555-123-4567", out)
        self.assertIn("[email]", out)
        self.assertIn("[phone]", out)
        # The matched (already-redacted) secret token must survive scrubbing.
        self.assertIn("AKIA...[redacted]...wxyz", out)

    def test_build_report_scrub_is_idempotent(self):
        # A snippet already scrubbed (e.g. by local_scanner) is unchanged.
        snippet = "owner=[email] key=AKIA...[redacted]...wxyz"
        report = build_report("p", [self._browser_finding(snippet)], scan_mode="local")
        self.assertEqual(report.findings[0].evidence.snippet, snippet)

    def test_serializers_carry_no_raw_pii(self):
        pan = " ".join(["4111", "1111", "1111", "1111"])  # built from parts to avoid PAN-scanner alerts
        snippet = f"card {pan} contact bob@corp.io key=AKIA...[redacted]...wxyz"
        report = build_report("t", [self._browser_finding(snippet)], scan_mode="browser")
        blob = format_sarif(report) + format_html(report) + json.dumps(report.to_dict())
        self.assertNotIn("bob@corp.io", blob)
        self.assertNotIn(pan, blob)


if __name__ == "__main__":
    unittest.main()
