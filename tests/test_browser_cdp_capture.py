"""CDP network capture tests for browser-scan."""

from __future__ import annotations

import base64
import importlib.util
import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

from keyleak.browser_scanner import (
    CDP_MAX_BODY_BYTES,
    _CdpNetworkCapture,
    _decode_cdp_body,
    evaluate_findings_payload,
    _is_text_mime,
)
from keyleak.redaction import stable_id


def _fake_openai_key(*chunks):
    return "".join(("sk", "-proj-", *chunks))


SECRET = _fake_openai_key("ABCDEF123456", "7890SECRET", "VALUE0987654321")
FETCH_ONLY_SECRET = _fake_openai_key("XT9mQ2vL7pR4", "sN8wY3cH6zD1", "aF5uG0kJbE9tM2qV7")
HAS_PLAYWRIGHT = importlib.util.find_spec("playwright") is not None


class FakeCdpSession:
    def __init__(self, bodies=None):
        self.handlers = {}
        self.sent = []
        self.bodies = bodies or {}
        self.detached = False

    def send(self, method, params=None):
        self.sent.append((method, params or {}))
        if method == "Network.getResponseBody":
            return self.bodies.get((params or {}).get("requestId"), {"body": "", "base64Encoded": False})
        return {}

    def on(self, event_name, handler):
        self.handlers[event_name] = handler

    def emit(self, event_name, params):
        self.handlers[event_name](params)

    def detach(self):
        self.detached = True


class CdpBodyDecodingTests(unittest.TestCase):
    def test_base64_body_decodes_as_text(self):
        encoded = base64.b64encode(b'{"token":"value"}').decode("ascii")
        self.assertEqual(_decode_cdp_body({"body": encoded, "base64Encoded": True}), '{"token":"value"}')

    def test_oversized_body_is_skipped(self):
        body = "x" * (CDP_MAX_BODY_BYTES + 1)
        self.assertEqual(_decode_cdp_body({"body": body, "base64Encoded": False}), "")

    def test_text_mime_accepts_json_and_javascript(self):
        self.assertTrue(_is_text_mime("application/json"))
        self.assertTrue(_is_text_mime("", {"content-type": "application/javascript"}))
        self.assertFalse(_is_text_mime("image/png"))


class CdpNetworkCaptureTests(unittest.TestCase):
    def test_partial_source_maps_report_gaps_and_mask_original_names(self):
        url = "https://app.example.test/app.js"
        payload = json.dumps({"version": 3, "sources": [f"src/{SECRET}.ts", "absent.ts"],
                              "sourcesContent": [FETCH_ONLY_SECRET, None]})
        inline = "data:application/json;base64," + base64.b64encode(payload.encode()).decode()
        for location in ("app.js.map", inline):
            with self.subTest(inline=location == inline):
                capture = _CdpNetworkCapture(FakeCdpSession(), url, b"0" * 32)
                capture.source_maps[url] = location
                self.assertEqual(capture.scan_source_maps(lambda _: payload), 1)
                self.assertTrue(any("#src/" in f.source for f in capture.findings))
                report = json.dumps([f.to_dict() for f in capture.findings])
                self.assertNotIn(SECRET, report)
                self.assertNotIn(FETCH_ONLY_SECRET, report)

    def test_response_body_findings_are_redacted_and_keep_request_metadata(self):
        cdp = FakeCdpSession(bodies={
            "1": {"body": json.dumps({"api_key": SECRET}), "base64Encoded": False},
        })
        capture = _CdpNetworkCapture(cdp, "https://app.example.test/", b"0" * 32)
        capture.start()
        cdp.emit("Network.responseReceived", {
            "requestId": "1",
            "response": {
                "url": f"https://app.example.test/api/config?token={SECRET}#fragment",
                "status": 200,
                "mimeType": "application/json",
                "headers": {"content-type": "application/json"},
            },
        })
        cdp.emit("Network.loadingFinished", {"requestId": "1"})

        self.assertTrue(any(f.detector_id == "leak.openai_api_key" for f in capture.findings))
        payload = json.dumps([finding.to_dict() for finding in capture.findings])
        self.assertNotIn(SECRET, payload)
        finding = next(f for f in capture.findings if f.detector_id == "leak.openai_api_key")
        self.assertTrue(finding.evidence.request_url.startswith("https://app.example.test/api/config?token="))
        self.assertNotIn(SECRET, finding.evidence.request_url)
        self.assertEqual(finding.evidence.response_status, 200)
        self.assertTrue(finding.source.startswith("CDP Response Body:"))
        self.assertNotIn(SECRET, finding.source)
        self.assertEqual(
            finding.id,
            stable_id(
                finding.type,
                finding.detector_id,
                finding.source,
                finding.evidence.redacted_value,
                finding.evidence.line,
                finding.evidence.request_url,
            ),
        )
        self.assertNotIn("1", capture.requests)

    def test_unreadable_response_body_is_counted_unless_it_cannot_have_one(self):
        for method, status, expected in (("GET", 200, 1), ("POST", 201, 1), ("PUT", 200, 1), ("GET", 204, 0),
                                         ("GET", 302, 0), ("HEAD", 200, 0)):
            with self.subTest(method=method, status=status):
                cdp = FakeCdpSession()
                capture = _CdpNetworkCapture(cdp, "https://app.example.test/", b"0" * 32)
                capture.start()
                url = "https://app.example.test/api"
                cdp.emit("Network.requestWillBeSent", {"requestId": "1", "request": {"url": url, "method": method}})
                cdp.emit("Network.responseReceived", {
                    "requestId": "1", "response": {"url": url, "status": status, "mimeType": "application/json"},
                })
                cdp.send = mock.Mock(side_effect=RuntimeError("No data found"))
                cdp.emit("Network.loadingFinished", {"requestId": "1"})
                self.assertEqual(capture.unread_bodies, expected)

    def test_firebase_config_in_storage_keeps_its_finding(self):
        key = "AI" + "za" + "SyA1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q"
        config = f'{{apiKey: "{key}", authDomain: "acme.firebaseapp.com"}}'
        entry = {"detector_id": "baas.firebase_client_config", "type": "firebase_client_config", "severity": "medium",
                 "source": "localStorage:cfg", "value": f'apiKey: "{key}"', "context": config}
        report = evaluate_findings_payload([entry], "https://app.example.test/")
        self.assertEqual([f.detector_id for f in report.findings], ["baas.firebase_client_config"])

    def test_request_body_and_console_output_are_scanned(self):
        cdp = FakeCdpSession()
        capture = _CdpNetworkCapture(cdp, "https://app.example.test/", b"1" * 32)
        capture.start()
        cdp.emit("Network.requestWillBeSent", {
            "requestId": "2",
            "request": {
                "url": f"https://app.example.test/api/infer?token={SECRET}#fragment",
                "method": "POST",
                "headers": {"content-type": "application/json"},
                "postData": json.dumps({"token": SECRET}),
            },
        })
        cdp.emit("Runtime.consoleAPICalled", {
            "type": "log",
            "args": [{"value": SECRET}],
        })

        sources = [finding.source for finding in capture.findings]
        self.assertTrue(any(source.startswith("CDP Request Body:") for source in sources))
        self.assertTrue(any(source == "CDP Console log" for source in sources))
        payload = json.dumps([finding.to_dict() for finding in capture.findings])
        self.assertNotIn(SECRET, payload)

    def test_websocket_frames_are_scanned(self):
        cdp = FakeCdpSession()
        capture = _CdpNetworkCapture(cdp, "https://app.example.test/", b"3" * 32)
        capture.start()
        cdp.emit("Network.webSocketCreated", {
            "requestId": "ws-1",
            "url": f"wss://app.example.test/socket?token={SECRET}#fragment",
        })
        self.assertIn("ws-1", capture.requests)
        cdp.emit("Network.webSocketFrameReceived", {
            "requestId": "ws-1",
            "response": {"opcode": 1, "payloadData": json.dumps({"token": SECRET})},
        })

        finding = next(f for f in capture.findings if f.detector_id == "leak.openai_api_key")
        self.assertTrue(finding.source.startswith("CDP WebSocket Frame:"))
        self.assertTrue(finding.evidence.request_url.startswith("wss://app.example.test/socket?token="))
        self.assertNotIn(SECRET, finding.evidence.request_url)
        self.assertNotIn(SECRET, json.dumps([finding.to_dict() for finding in capture.findings]))
        cdp.emit("Network.webSocketClosed", {"requestId": "ws-1"})
        self.assertNotIn("ws-1", capture.requests)

    def test_log_entries_are_scanned(self):
        cdp = FakeCdpSession()
        capture = _CdpNetworkCapture(cdp, "https://app.example.test/", b"4" * 32)
        capture.start()
        cdp.emit("Log.entryAdded", {
            "entry": {
                "level": "warning",
                "url": f"https://app.example.test/log?token={SECRET}#fragment",
                "text": SECRET,
            },
        })

        sources = [finding.source for finding in capture.findings]
        self.assertIn("CDP Log warning", sources)
        self.assertNotIn(SECRET, json.dumps([finding.to_dict() for finding in capture.findings]))

    def test_unavailable_response_body_does_not_fail_capture(self):
        class FailingBodySession(FakeCdpSession):
            def send(self, method, params=None):
                if method == "Network.getResponseBody":
                    raise RuntimeError("body evicted")
                return super().send(method, params)

        cdp = FailingBodySession()
        capture = _CdpNetworkCapture(cdp, "https://app.example.test/", b"2" * 32)
        capture.start()
        cdp.emit("Network.responseReceived", {
            "requestId": "3",
            "response": {
                "url": "https://app.example.test/api/config",
                "status": 200,
                "mimeType": "application/json",
                "headers": {"content-type": "application/json"},
            },
        })
        cdp.emit("Network.loadingFinished", {"requestId": "3"})
        self.assertEqual(capture.findings, [])
        self.assertNotIn("3", capture.requests)

    def test_failed_http_request_is_forgotten(self):
        cdp = FakeCdpSession()
        capture = _CdpNetworkCapture(cdp, "https://app.example.test/", b"5" * 32)
        capture.start()
        cdp.emit("Network.requestWillBeSent", {
            "requestId": "failed-1",
            "request": {"url": "https://app.example.test/missing", "method": "GET"},
        })
        self.assertIn("failed-1", capture.requests)
        cdp.emit("Network.loadingFailed", {"requestId": "failed-1"})
        self.assertNotIn("failed-1", capture.requests)


_PAGES = {
    "/forbidden": (403, "text/html", b"<title>Access denied</title>"),
    "/inline": (200, "text/html", f'<script>var key = "{FETCH_ONLY_SECRET}";</script>'.encode()),
    "/storage": (200, "text/html", (
        f'<script>localStorage.setItem("keys", "{SECRET} {FETCH_ONLY_SECRET}");</script>'
    ).encode()),
    "/long-key": (200, "text/html", (
        "<script>localStorage.setItem('k', '-----BEGIN RSA PRIV' + 'ATE KEY-----' + 'Ab3d'.repeat(1700)"
        " + '-----END RSA PRIV' + 'ATE KEY-----')</script>"
    ).encode()),
    "/bundle": (200, "text/html", b'<script src="/bundle.js"></script>'),
    "/bundle.js": (200, "text/javascript", b"/*" + b"x " * 1_500_000 + b'*/ var key = "' + FETCH_ONLY_SECRET.encode() + b'";'),
}


class _CdpFixtureHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path in _PAGES:
            status, content_type, body = _PAGES[self.path]
            self.send_response(status)
            self.send_header("content-type", content_type)
            self.send_header("content-length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if self.path == "/config":
            body = json.dumps({"api_key": FETCH_ONLY_SECRET}).encode("utf-8")
            self.send_response(200)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        body = b"""
<!doctype html>
<html>
<body>
  <script>
    fetch('/config').then(function (response) {
      return response.json();
    }).then(function () {
      document.body.dataset.loaded = 'true';
    });
  </script>
</body>
</html>
"""
        self.send_response(200)
        self.send_header("content-type", "text/html")
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format, *args):
        return


@unittest.skipUnless(HAS_PLAYWRIGHT, "Playwright not installed; live CDP integration skipped.")
class BrowserCdpIntegrationTests(unittest.TestCase):
    def test_browser_scan_captures_fetch_response_body_via_cdp(self):
        report = self._scan("/")
        matching = [
            finding for finding in report.findings
            if finding.detector_id == "leak.openai_api_key"
            and finding.source.startswith("CDP Response Body:")
        ]
        self.assertTrue(matching, "expected CDP response body to surface the fetch-only key")
        payload = json.dumps(report.to_dict())
        self.assertNotIn(FETCH_ONLY_SECRET, payload)

    def test_error_page_is_not_reported_as_safe(self):
        report = self._scan("/forbidden")
        self.assertEqual(report.verdict["status"], "REVIEW")
        self.assertIn("HTTP 403", " ".join(report.extra["coverage"]["reasons"]))

    def test_key_in_a_large_bundle_is_found(self):
        self.assertEqual(self._scan("/bundle").verdict["status"], "BLOCK_SHIP")

    def test_inline_key_is_reported_once(self):
        found = [f for f in self._scan("/inline").findings if f.detector_id == "leak.openai_api_key"]
        self.assertEqual(len(found), 1)

    def test_every_key_in_one_storage_value_is_reported(self):
        found = [f for f in self._scan("/storage").findings if f.source.startswith("localStorage")]
        self.assertEqual(len(found), 2)

    def test_long_private_key_in_storage_is_reported(self):
        found = [f.detector_id for f in self._scan("/long-key").findings]
        self.assertIn("leak.private_key", found)

    def _scan(self, path):
        from keyleak.browser_scanner import run_browser_scan

        server = ThreadingHTTPServer(("127.0.0.1", 0), _CdpFixtureHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            url = f"http://127.0.0.1:{server.server_port}{path}"
            try:
                return run_browser_scan(
                    url, scan_budget_seconds=5, target_guard=lambda _host: None,
                )
            except Exception as exc:
                message = str(exc)
                if "playwright install" in message or "Executable doesn't exist" in message:
                    self.skipTest(f"Playwright Chromium is not installed: {message}")
                raise
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)


if __name__ == "__main__":
    unittest.main()
