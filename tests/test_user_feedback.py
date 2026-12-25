"""Problems first-time users hit in 0.9.0, checked through the same commands they typed."""

import base64
import contextlib
import http.server
import importlib.util
import io
import json
import os
import socket
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from keyleak.audit import AuditOptions, run_audit
from keyleak.cli import main
from keyleak.diff import diff_reports
from keyleak.models import Evidence, Finding, ScanReport, build_coverage
from keyleak.sourcemaps import find_sourcemap_url
from tests.test_detection_accuracy import KEYS, _chars, _write


def _run(*args):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            code = main(list(args))
        except SystemExit as exc:
            code = exc.code
    return code, out.getvalue(), err.getvalue()


def _supabase_jwt(role):
    encode = lambda part: base64.urlsafe_b64encode(json.dumps(part).encode()).decode().rstrip("=")
    return ".".join((encode({"alg": "HS256", "typ": "JWT"}), encode({"iss": "supabase", "role": role}), _chars(43)))


class CommandLineTests(unittest.TestCase):
    def test_version(self):
        from keyleak import __version__
        self.assertEqual(_run("--version"), (0, f"keyleak {__version__}\n", ""))

    def test_local_defaults_to_the_current_folder(self):
        previous = os.getcwd()
        with tempfile.TemporaryDirectory() as root:
            _write(root, "a.py", f'K = "{KEYS["github_pat"]}"\n')
            os.chdir(root)
            try:
                self.assertEqual(_run("local")[0], 2)
            finally:
                os.chdir(previous)

    def test_a_wrong_target_says_what_to_type(self):
        code, out, err = _run("local", "localhost:3000", "--json")
        self.assertEqual((code, json.loads(out)["coverage_status"]), (2, "incomplete"))
        self.assertIn("browser-scan", err)
        code, out, err = _run("browser-scan", "localhost:3000")
        self.assertEqual((code, out), (1, ""))
        self.assertIn("https://localhost:3000", err)

    def test_an_empty_folder_does_not_look_like_a_pass(self):
        with tempfile.TemporaryDirectory() as root:
            code, out, _err = _run("local", root)
        self.assertEqual(code, 0)
        self.assertTrue(out.startswith("NOTHING SCANNED"), out)

    def test_text_output_gives_the_line_and_a_fix(self):
        with tempfile.TemporaryDirectory() as root:
            _write(root, "a.py", f'\n\nK = "{KEYS["github_pat"]}"\n')
            _code, out, err = _run("local", root)
        self.assertRegex(out, r"github_pat at \S+a\.py:3: \[redacted:\w+\]\n  Fix: \S+")
        self.assertEqual(err, "")

    def test_html_report_says_where_the_key_is(self):
        with tempfile.TemporaryDirectory() as root:
            _write(root, "a.py", f'\nK = "{KEYS["github_pat"]}"\n')
            _code, out, _err = _run("local", root, "--html")
        self.assertIn("a.py:2", out)

    def test_explain_accepts_the_name_a_report_prints(self):
        self.assertEqual(_run("explain", "github_pat")[1].splitlines()[2:], _run("explain", "leak.github_pat")[1].splitlines()[2:])


class RetestCommandTests(unittest.TestCase):
    def test_self_audit(self):
        with tempfile.TemporaryDirectory() as root:
            _write(root, "a.py", "print(1)\n")
            report = json.loads(_run("self-audit", root, "--json")[1])
        self.assertTrue(report["retest_command"].startswith("keyleak self-audit "))

    def test_audit_keeps_its_options(self):
        with tempfile.TemporaryDirectory() as root, tempfile.TemporaryDirectory() as out:
            _write(root, "a.py", "print(1)\n")
            report = json.loads(_run("--offline", "audit", root, "--intent", "ship", "--fail-on", "low", "--out-dir", out, "--json")[1])
        command = report["retest_command"]
        for expected in ("keyleak --offline audit", "--fail-on low", f"--out-dir {Path(out).resolve()}"):
            self.assertIn(expected, command)


class CoverageTests(unittest.TestCase):
    def test_audit_of_a_clean_repo_can_pass(self):
        with tempfile.TemporaryDirectory() as root, tempfile.TemporaryDirectory() as out:
            _write(root, "a.py", "print(1)\n")
            _write(root, ".github/workflows/ci.yml", "on: push\njobs: {}\n")
            report = run_audit(AuditOptions(target=root, intent="security-audit", out_dir=out))
        phase = next(p for p in report.extra["audit_coverage"]["phases"] if p["id"] == "self_audit")
        self.assertEqual((phase["status"], phase["skipped_checks"]), ("completed", ["poetry_lock_drift_external_command"]))
        self.assertEqual(report.coverage_status, "complete")

    def test_an_audit_that_does_not_exist_is_not_a_gap(self):
        def status(audit):
            coverage = build_coverage("files", attempted=1, completed=1, failed=0, reasons=[])
            return ScanReport("t", "local", [], extra={"coverage": coverage, "database_audits": [{"status": audit}]}).coverage_status
        self.assertEqual(status("not_supported"), "complete")
        self.assertEqual(status("metadata_required"), "incomplete")


class DiffTests(unittest.TestCase):
    def test_without_fingerprints_only_added_findings_are_new(self):
        def report(run, count):
            return ScanReport("t", "local", [
                Finding(type="github_pat", severity="critical", confidence=0.9, detector_id="leak.github_pat", source="a.py",
                        id=f"{run}-{index}", evidence=Evidence(source="a.py"), risk_reason="", remediation="")
                for index in range(count)
            ])
        self.assertEqual(diff_reports(report("old", 2), report("new", 2)).findings, [])
        self.assertEqual(len(diff_reports(report("old", 2), report("new", 3)).findings), 1)

    def test_diff_reports_a_replaced_key_when_both_scans_have_fingerprints(self):
        def report(fingerprint):
            # Self-audit findings never have a fingerprint.
            findings = [Finding(kind, "high", 0.9, f"leak.{kind}", "a.py", Evidence("a.py"), "", "", id=f"{kind}{fingerprint}", fingerprint=value)
                        for kind, value in (("github_pat", fingerprint), ("workflow_uses_tag_pinned", None))]
            return ScanReport("t", "audit", findings)

        self.assertEqual([f.type for f in diff_reports(report("one"), report("two")).findings], ["github_pat"])


class SupabaseAdminKeyTests(unittest.TestCase):
    def _severities(self, text):
        with tempfile.TemporaryDirectory() as root:
            _write(root, "app/page.tsx", text)
            code, out, _err = _run("local", root, "--json")
        return code, [(f["type"], f["severity"]) for f in json.loads(out)["findings"]]

    def test_admin_keys_block_and_the_anon_key_does_not(self):
        self.assertEqual(self._severities(f'createClient(u, "{_supabase_jwt("service_role")}")'), (2, [("jwt_token", "critical")]))
        self.assertEqual(self._severities(f'createClient(u, "sb_secret_{_chars(22)}_{_chars(8)}")'), (2, [("supabase_secret_key", "critical")]))
        self.assertEqual(self._severities(f'createClient(u, "{_supabase_jwt("anon")}")'), (0, [("jwt_token", "low")]))
        self.assertEqual(self._severities('const k = "sb_secret_your_secret_key_here"'), (0, []))

    def test_a_page_scan_rates_it_the_same(self):
        from keyleak.browser_scanner import evaluate_findings_payload
        report = evaluate_findings_payload(
            [{"type": "jwt_token", "detector_id": "leak.jwt_token", "severity": "medium", "source": "document", "value": _supabase_jwt("service_role")}],
            "https://app.example.test/",
        )
        self.assertEqual([f.severity for f in report.findings], ["critical"])


class ConfigFileTests(unittest.TestCase):
    def test_aws_secret_below_its_access_key(self):
        with tempfile.TemporaryDirectory() as root:
            _write(root, "main.tf", f'provider "aws" {{\n  access_key = "{KEYS["aws_access_key"]}"\n  secret_key = "{_chars(40)}"\n}}\n')
            lines = {f["type"]: f["evidence"]["line"] for f in json.loads(_run("local", root, "--json")[1])["findings"]}
        self.assertEqual((lines.get("aws_access_key"), lines.get("aws_secret_key")), (2, 3))

    def test_a_supabase_admin_key_in_docs_is_not_hidden(self):
        with tempfile.TemporaryDirectory() as root:
            _write(root, "docs/deploy.md", f'KEY={_supabase_jwt("service_role")}\nPUBLIC={_supabase_jwt("anon")}\n')
            findings = json.loads(_run("local", root, "--json")[1])["findings"]
        self.assertEqual([(f["severity"], f["evidence"]["line"]) for f in findings], [("medium", 1)])

    def test_an_indented_mcp_config(self):
        config = {"mcpServers": {"crm": {"command": "npx", "env": {"REGION": "eu", "ACME_API_KEY": _chars(32)}}}}
        with tempfile.TemporaryDirectory() as root:
            _write(root, ".mcp.json", json.dumps(config, indent=2))
            self.assertEqual(_run("local", root)[0], 2)
            config["mcpServers"]["crm"]["env"]["ACME_API_KEY"] = "${ACME_API_KEY}"
            _write(root, ".mcp.json", json.dumps(config, indent=2))
            self.assertEqual(_run("local", root)[0], 0)

    def test_long_whitespace_does_not_stall_a_scan(self):
        gap = " " * 20_000 + "x"
        with tempfile.TemporaryDirectory() as root:
            _write(root, "a.txt", f'{KEYS["aws_access_key"]}{gap}\n//# sourceMappingURL=a.js.map{gap}\n')
            started = time.monotonic()
            _run("local", root)
        find_sourcemap_url(f"//# sourceMappingURL=a.js.map{gap}")
        self.assertLess(time.monotonic() - started, 20)

    def test_compose_files_are_checked_like_any_config(self):
        with tempfile.TemporaryDirectory() as root:
            _write(root, "docker-compose.yml", f'services:\n  api:\n    environment:\n      TOKEN: {KEYS["github_pat"]}\n')
            self.assertEqual(_run("local", root)[0], 2)


class _Site(http.server.BaseHTTPRequestHandler):
    MAP_KEY = "gh" + "p_" + _chars(36)
    INLINE_KEY = "gh" + "p_" + _chars(36)

    def do_GET(self):
        pages = {
            "/map": ("text/html", "<script src=/app.js></script>"),
            "/app.js": ("text/javascript", "var a=1;\n//# sourceMappingURL=app.js.map"),
            "/app.js.map": ("application/json", json.dumps({
                "version": 3, "sources": ["src/api.ts"], "mappings": "",
                "sourcesContent": [f'const token = "{self.MAP_KEY}"'],
            })),
            "/nomap": ("text/html", "<script src=/gone.js></script>"),
            "/gone.js": ("text/javascript", "var a=1;\n//# sourceMappingURL=gone.js.map"),
            "/slowmap": ("text/html", "<script src=/slow.js></script>"),
            "/slow.js": ("text/javascript", "var a=1;\n//# sourceMappingURL=slow.js.map"),
            "/slow.js.map": ("application/json", " " * 400),
            "/spa": ("text/html", "<script src=/spa.js></script>"),
            "/spa.js": ("text/javascript", "var a=1;\n//# sourceMappingURL=spa.js.map"),
            "/spa.js.map": ("text/html", "<div id=app></div>"),
            "/hang": ("text/html", f'<script>var t="{self.INLINE_KEY}"</script><img src=/never.png>'),
            "/poll": ("text/html", f'<script>var t="{self.INLINE_KEY}";setInterval(()=>fetch("/ping"),100)</script>'),
            "/ping": ("text/plain", "ok"),
        }
        if self.path == "/never.png":
            time.sleep(12)
        kind, body = pages.get(self.path, ("text/plain", ""))
        self.send_response(200 if self.path in pages else 404)
        self.send_header("Content-Type", kind)
        self.end_headers()
        if self.path != "/slow.js.map":
            self.wfile.write(body.encode())
            return
        try:
            for byte in body.encode():
                self.wfile.write(bytes([byte]))
                self.wfile.flush()
                time.sleep(0.1)
        except OSError:
            pass  # The scanner hung up.

    def log_message(self, *_args):
        pass


def _chromium_installed():
    if importlib.util.find_spec("playwright") is None:
        return False
    from keyleak.doctor import check_playwright
    return check_playwright().status == "ok"


@unittest.skipUnless(_chromium_installed(), "Playwright Chromium is not installed.")
class LivePageTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Site)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.addClassCleanup(cls.server.server_close)
        cls.addClassCleanup(cls.server.shutdown)
        cls.base = f"http://127.0.0.1:{cls.server.server_address[1]}"
        environment = mock.patch.dict("os.environ", {"KEYLEAK_ALLOW_PRIVATE_TARGETS": "1"})
        environment.start()
        cls.addClassCleanup(environment.stop)

    def _scan(self, path, budget="30"):
        code, out, err = _run("browser-scan", self.base + path, "--scan-budget", budget, "--json")
        self.assertTrue(out, err)
        return code, json.loads(out)

    def test_a_key_in_a_published_source_map(self):
        code, report = self._scan("/map")
        self.assertEqual(code, 2)
        self.assertIn(f"Source map: {self.base}/app.js.map#src/api.ts", [f["source"] for f in report["findings"] if f["type"] == "github_pat"])

    def test_a_source_map_that_is_not_published_is_not_a_gap(self):
        for page in ("/nomap", "/spa"):
            with self.subTest(page=page):
                self.assertEqual(self._scan(page)[1]["coverage_status"], "complete")

    def test_a_source_map_that_trickles_in_does_not_hold_up_the_scan(self):
        with mock.patch("keyleak.browser_scanner.SOURCE_MAP_SECONDS", 2):
            started = time.monotonic()
            report = self._scan("/slowmap")[1]
        self.assertLess(time.monotonic() - started, 35)
        self.assertEqual(report["coverage_status"], "incomplete")

    def test_a_page_that_never_goes_quiet_is_scanned_and_marked_incomplete(self):
        for page in ("/poll", "/hang"):
            with self.subTest(page=page):
                report = self._scan(page, budget="5")[1]
                self.assertIn("github_pat", [f["type"] for f in report["findings"]])
                self.assertEqual(report["coverage_status"], "incomplete")

    def test_a_dead_port_is_named_as_such(self):
        with socket.socket() as unused:
            unused.bind(("127.0.0.1", 0))
            url = f"http://127.0.0.1:{unused.getsockname()[1]}/"
        code, _out, err = _run("browser-scan", url)
        self.assertEqual(code, 1)
        self.assertIn("nothing answered at that address", err)


if __name__ == "__main__":
    unittest.main()
