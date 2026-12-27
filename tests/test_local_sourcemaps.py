"""Offline source-map coverage and original-source attribution."""

import base64
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from keyleak.local_scanner import scan_path
from tests.test_detection_accuracy import KEYS, _write


def _map(sources, contents):
    text = json.dumps({"version": 3, "sources": sources, "sourcesContent": contents})
    return text.replace(KEYS["github_pat"], r"\u0067" + KEYS["github_pat"][1:])


class LocalSourceMapTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.original = _map(["src/app.ts"], ["\n" + KEYS["github_pat"]])

    def assert_gap(self, report):
        coverage = report.extra["coverage"]
        self.assertEqual(coverage["status"], "incomplete")
        self.assertEqual(coverage["attempted"], coverage["completed"] + coverage["skipped"] + coverage["failed"])
        self.assertTrue(any("source map" in reason for reason in coverage["reasons"]))

    def test_standalone_map_scans_decoded_original_and_preserves_raw_metadata(self):
        source = _write(self.root, "app.js.map", self.original.replace('"version"', '"tag":"' + KEYS["npm_token"] + '","version"'))
        report = scan_path(str(source))
        matches = [f for f in report.findings if f.type == "github_pat"]
        self.assertEqual([(f.source.split("#")[-1], f.evidence.line) for f in matches], [("src/app.ts", 2)])
        self.assertTrue(any(f.type == "npm_token" for f in report.findings))
        self.assertEqual(report.extra["coverage"]["status"], "complete")

    def test_companion_already_scanned_by_bundle_is_not_reconstructed_twice(self):
        _write(self.root, "app.mjs", "const x = 1;")
        _write(self.root, "z.js", "//# sourceMappingURL=app.map")
        _write(self.root, "app.map", self.original)
        report = scan_path(str(self.root))
        self.assertEqual([Path(f.source).name for f in report.findings if f.type == "github_pat"], ["app.ts"])
        self.assertTrue(any(f.source.endswith("app.mjs#src/app.ts") for f in report.findings))

    def test_embedded_source_limit_keeps_earlier_findings_and_reports_a_gap(self):
        source = _write(self.root, "app.map", _map(["one", "two"], [KEYS["github_pat"]] * 2))
        with patch("keyleak.sourcemaps.MAX_EMBEDDED_SOURCES", 1):
            report = scan_path(str(source))
        self.assert_gap(report)
        self.assertEqual([f.source.split("#")[-1] for f in report.findings], ["one"])

    def test_malformed_payloads_do_not_abort_or_hide_bundle_findings(self):
        bundle = _write(self.root, "app.js", KEYS["npm_token"] + "\n//# sourceMappingURL=app.js.map")
        for payload in [_map(["a"], {"bad": 1}), _map(5, 1), _map(["a"], "not an array"),
                        "[" * 1200 + "]" * 1200, '{"version":3,"sections":[]}', _map([], []), _map(["a"], [None])]:
            with self.subTest(size=len(payload)):
                _write(self.root, "app.js.map", payload)
                report = scan_path(str(bundle))
                self.assert_gap(report)
                self.assertTrue(any(f.type == "npm_token" for f in report.findings))

    def test_sparse_maps_keep_available_sources_and_record_missing_entries(self):
        payload = _map(["absent.ts", "valid.ts", "truncated.ts"], [None, KEYS["github_pat"]])
        encoded = base64.b64encode(payload.encode()).decode()
        for name, text in [("app.map", payload), ("app.js", "//# sourceMappingURL=data:application/json;base64," + encoded)]:
            with self.subTest(name=name):
                report = scan_path(str(_write(self.root, name, text)))
                self.assert_gap(report)
                self.assertTrue(any(f.type == "github_pat" and f.source.endswith("#valid.ts") for f in report.findings))

    def test_missing_names_do_not_discard_embedded_text_or_collapse_locations(self):
        for sources in [[], [None, 7], "invalid"]:
            with self.subTest(sources=sources):
                report = scan_path(str(_write(self.root, "raw.map", _map(sources, [KEYS["github_pat"]] * 2))))
                self.assert_gap(report)
                self.assertEqual(len({f.source for f in report.findings if f.type == "github_pat"}), 2)

    def test_conventional_map_sidecars_cannot_follow_symlinks_outside_the_scan(self):
        bundle = _write(self.root, "src/app.js", "//# sourceMappingURL=missing.map")
        outside = _write(self.root, "outside.map", self.original)
        for name in ("app.js.map", "app.map"):
            with self.subTest(name=name):
                link = bundle.with_name(name)
                link.symlink_to(outside)
                report = scan_path(str(bundle))
                link.unlink()
                self.assert_gap(report)
                self.assertFalse(any(f.type == "github_pat" for f in report.findings))

    def test_invalid_implicit_sidecar_reports_a_coverage_gap(self):
        bundle = _write(self.root, "src/app.js", "const ok = 1;")
        _write(self.root, "src/app.js.map", "{")
        self.assert_gap(scan_path(str(bundle)))
