import io
import ssl
import unittest
import uuid
from unittest import mock

import attack_vector_scanner as scanner


class AttackVectorTLSTests(unittest.TestCase):
    def test_certificate_inspection_requires_verified_tls_12_before_handshake(self):
        context = ssl.create_default_context()
        context.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED

        def handshake(*args, **kwargs):
            self.assertGreaterEqual(context.minimum_version, ssl.TLSVersion.TLSv1_2)
            self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)
            self.assertTrue(context.check_hostname)
            self.assertEqual(kwargs["server_hostname"], "example.test")
            connection = mock.MagicMock()
            connection.__enter__.return_value.getpeercert.return_value = {}
            return connection

        with (
            mock.patch.object(scanner.ssl, "create_default_context", return_value=context),
            mock.patch.object(scanner.socket, "create_connection"),
            mock.patch.object(context, "wrap_socket", side_effect=handshake),
        ):
            findings = scanner._check_tls_posture("example.test", "https://example.test/")
            context.minimum_version = ssl.TLSVersion.TLSv1_3
            scanner._check_tls_posture("example.test", "https://example.test/")
            self.assertEqual(context.minimum_version, ssl.TLSVersion.TLSv1_3)
        self.assertEqual(findings, [])


class AdminEndpointTests(unittest.TestCase):
    def _paths(self, answer):
        def get(url, **_kwargs):
            status, location, body = answer(url)
            response = scanner.requests.Response()
            response.status_code = status
            response.headers["Location"] = location
            response.raw = io.BytesIO(body.encode())
            return response

        session = mock.Mock()
        session.get.side_effect = get
        findings = scanner._check_admin_endpoints("https://app.example", session, float("inf"))
        return [finding["url"] for finding in findings]

    def test_catch_all_responses_are_not_admin_pages(self):
        self.assertEqual(self._paths(lambda url: (200, "", f"<title>App</title>{url}<i n='{uuid.uuid4()}'>")), [])
        self.assertEqual(
            self._paths(lambda _url: (200, "", f'<title>App</title><a href="/admin">Sign in</a><i n="{uuid.uuid4()}">')), []
        )
        self.assertEqual(self._paths(lambda url: (302, "/signin?next=" + url.rsplit("/", 1)[1], "")), [])

    def test_empty_pages_do_not_hide_an_admin_page(self):
        self.assertIn("https://app.example/admin", self._paths(lambda _url: (200, "", "")))

    def test_admin_page_that_differs_from_a_missing_path_is_reported(self):
        for missing_status in (404, 200):
            with self.subTest(missing_status=missing_status):
                self.assertEqual(self._paths(
                    lambda url: (200, "", "<title>Admin2026</title>") if url.endswith("/admin")
                    else (missing_status, "", "<title>Error404</title>")
                ), ["https://app.example/admin"])
