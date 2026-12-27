"""Tests for the SSRF scan-target guard (keyleak/net_guard.py).

IP literals are used as the hostname so getaddrinfo resolves without real DNS.
"""

from __future__ import annotations

import unittest

from keyleak.net_guard import (
    SSRFBlocked,
    guarded_request,
    scan_target_block_reason as block,
    url_block_reason,
)


class _FakeResp:
    def __init__(self, status_code, headers=None, text=""):
        self.status_code = status_code
        self.headers = headers or {}
        self.text = text


class _FakeSession:
    """Records requests and returns canned responses in order."""

    def __init__(self, responses):
        self._responses = list(responses)
        self.calls = []

    def request(self, method, url, **kwargs):
        self.calls.append((method, url, kwargs.get("allow_redirects")))
        return self._responses.pop(0)


class NetGuardTests(unittest.TestCase):
    def test_public_ip_allowed(self):
        self.assertIsNone(block("93.184.216.34"))

    def test_loopback_blocked_by_default(self):
        self.assertIsNotNone(block("127.0.0.1"))

    def test_private_blocked_by_default(self):
        self.assertIsNotNone(block("10.0.0.1"))
        self.assertIsNotNone(block("192.168.1.5"))

    def test_loopback_and_private_allowed_with_optin(self):
        self.assertIsNone(block("127.0.0.1", allow_private=True))
        self.assertIsNone(block("10.0.0.1", allow_private=True))

    def test_cloud_metadata_always_blocked(self):
        # Link-local / metadata must stay blocked even with the opt-in.
        self.assertIsNotNone(block("169.254.169.254"))
        self.assertIsNotNone(block("169.254.169.254", allow_private=True))

    def test_empty_host_blocked(self):
        self.assertIsNotNone(block(""))
        self.assertIsNotNone(block(None))


class GuardedRequestTests(unittest.TestCase):
    """guarded_request must (a) never auto-follow redirects, and (b) re-validate
    every redirect Location so a public host cannot 302 into an internal one
    (audit gate MF-1)."""

    def test_blocks_redirect_to_internal_host(self):
        # Public first hop redirects to cloud metadata → must raise, and must
        # NOT issue a second request to the internal target.
        sess = _FakeSession([
            _FakeResp(302, {"location": "http://169.254.169.254/latest/meta-data/"}),
        ])
        with self.assertRaises(SSRFBlocked):
            guarded_request("GET", "https://93.184.216.34/", session=sess)
        # Only the first hop was attempted; the internal redirect was refused.
        self.assertEqual(len(sess.calls), 1)
        # And auto-redirects were disabled on the request we did make.
        self.assertEqual(sess.calls[0][2], False)

    def test_blocks_initial_internal_target_without_request(self):
        sess = _FakeSession([_FakeResp(200)])
        with self.assertRaises(SSRFBlocked):
            guarded_request("GET", "http://10.0.0.5/x", session=sess)
        self.assertEqual(sess.calls, [])  # never even issued

    def test_follows_public_redirect_chain(self):
        sess = _FakeSession([
            _FakeResp(301, {"location": "https://93.184.216.34/v2"}),
            _FakeResp(200, text="ok"),
        ])
        resp = guarded_request("GET", "https://93.184.216.34/v1", session=sess)
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(len(sess.calls), 2)

    def test_strips_credentials_on_cross_host_redirect(self):
        # An auth token must not be forwarded to a different host on redirect.
        sess = _FakeSession([
            _FakeResp(302, {"location": "https://8.8.8.8/v2"}),
            _FakeResp(200),
        ])

        captured = []
        orig = sess.request
        def record(method, url, **kw):
            captured.append(dict(kw.get("headers") or {}))
            return orig(method, url, **kw)
        sess.request = record

        guarded_request("GET", "https://93.184.216.34/v1", session=sess,
                        headers={"Authorization": "Bearer X", "Cookie": "s=1", "Accept": "*/*"})
        self.assertIn("Authorization", captured[0])           # first hop keeps creds
        self.assertNotIn("Authorization", captured[1])         # cross-host hop drops them
        self.assertNotIn("Cookie", captured[1])
        self.assertIn("Accept", captured[1])                   # non-cred headers survive

    def test_post_downgrades_to_get_on_303(self):
        sess = _FakeSession([
            _FakeResp(303, {"location": "https://93.184.216.34/done"}),
            _FakeResp(200),
        ])
        guarded_request("POST", "https://93.184.216.34/submit", session=sess, data="x=1")
        self.assertEqual(sess.calls[0][0], "POST")
        self.assertEqual(sess.calls[1][0], "GET")  # 303 → GET

    def test_redirect_credentials_are_origin_scoped(self):
        for destination, retain in (
            ("https://93.184.216.34:443/next", True),
            ("https://93.184.216.34:8443/next", False),
            ("http://93.184.216.34/next", False),
        ):
            with self.subTest(destination=destination):
                sess = _FakeSession([_FakeResp(302, {"location": destination}), _FakeResp(200)])
                captured = []
                request = sess.request

                def record(method, url, **kwargs):
                    captured.append(kwargs)
                    return request(method, url, **kwargs)

                sess.request = record
                guarded_request("GET", "https://93.184.216.34/start", session=sess,
                                headers={"x-api-key": "fixture", "Accept": "*/*"},
                                auth=("fixture", "fixture"), cookies={"fixture": "fixture"})
                self.assertIn("x-api-key", captured[0]["headers"])
                self.assertEqual("x-api-key" in captured[1]["headers"], retain)
                self.assertEqual("auth" in captured[1], retain)
                self.assertEqual("cookies" in captured[1], retain)
                self.assertEqual(captured[1]["headers"]["Accept"], "*/*")

    def test_write_is_not_replayed_across_origins(self):
        sess = _FakeSession([_FakeResp(307, {"location": "https://93.184.216.34:8443/next"})])
        with self.assertRaises(SSRFBlocked):
            guarded_request("POST", "https://93.184.216.34/start", session=sess, data="fixture")
        self.assertEqual(len(sess.calls), 1)

    def test_only_a_real_body_blocks_a_cross_origin_get(self):
        redirect = {"location": "https://93.184.216.34:8443/next"}
        for empty in ({"data": {}}, {"files": {}}):
            sess = _FakeSession([_FakeResp(302, redirect), _FakeResp(200)])
            resp = guarded_request("GET", "https://93.184.216.34/start", session=sess, **empty)
            self.assertEqual(resp.status_code, 200, empty)
        for body in ({"data": "x"}, {"files": {"f": b"x"}}, {"json": {}}, {"json": []}):
            sess = _FakeSession([_FakeResp(302, redirect), _FakeResp(200)])
            with self.assertRaises(SSRFBlocked, msg=body):
                guarded_request("GET", "https://93.184.216.34/start", session=sess, **body)
            self.assertEqual(len(sess.calls), 1, body)

    def test_malformed_redirect_port_is_a_bounded_error(self):
        sess = _FakeSession([_FakeResp(302, {"location": "https://93.184.216.34:invalid/"})])
        with self.assertRaisesRegex(SSRFBlocked, "^Invalid redirect URL\\.$"):
            guarded_request("GET", "https://93.184.216.34/start", session=sess)
        self.assertEqual(len(sess.calls), 1)

    def test_too_many_redirects_raises(self):
        sess = _FakeSession([_FakeResp(302, {"location": "https://93.184.216.34/next"}) for _ in range(10)])
        with self.assertRaises(SSRFBlocked):
            guarded_request("GET", "https://93.184.216.34/", session=sess, max_redirects=2)

    def test_url_block_reason_parses_host(self):
        self.assertIsNone(url_block_reason("https://93.184.216.34/path"))
        self.assertIsNotNone(url_block_reason("http://169.254.169.254/"))
        self.assertIsNotNone(url_block_reason("notaurl"))

    def test_url_block_reason_rejects_non_http_schemes(self):
        # R2 hardening: only http(s) may egress (gopher/ftp/file/data blocked).
        for url in ["gopher://93.184.216.34:6379/", "ftp://93.184.216.34/x",
                    "file:///etc/passwd", "data:text/plain,hi"]:
            self.assertIsNotNone(url_block_reason(url), url)


if __name__ == "__main__":
    unittest.main()
