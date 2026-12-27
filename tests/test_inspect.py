import base64
import contextlib
import hashlib
import io
import json
import struct
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import requests

from keyleak.cli import main
from keyleak.binary_scanner import scan_binary_bytes
from keyleak.detectors import CONTEXT_CREDENTIAL, Detector, detectors_for_packs
from keyleak.local_scanner import scan_path, scan_text
from keyleak.redaction import redact_value
from tests.test_binary_scanner import SECOND_CANARY
from tests.test_detection_accuracy import KEYS


def dex_fixture(*strings):
    offset = 112 + 4 * len(strings)
    data = bytearray(offset)
    data[:8] = b"dex\n039\0"
    struct.pack_into("<II", data, 56, len(strings), 112)
    for index, value in enumerate(strings):
        struct.pack_into("<I", data, 112 + 4 * index, len(data))
        length = len(value.decode().encode("utf-16-le")) // 2
        if length >= 128:
            data.append(128 | (length & 127))
            length >>= 7
        data.append(length)
        data.extend(value + b"\0")
    struct.pack_into("<III", data, 32, len(data), 112, 0x12345678)
    struct.pack_into("<II", data, 104, len(data) - offset, offset)
    return data


class InspectTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()

    def cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(list(args))
        self.assertNotIn(SECOND_CANARY.decode(), out.getvalue() + err.getvalue())
        return code, out.getvalue(), err.getvalue()

    def test_dex_reads_indexed_strings_and_preserves_offsets_after_multibyte_prefix(self):
        path = self.root / "classes2.dex"
        data = dex_fixture(b"ordinary", b"." * 140 + "é ".encode() + SECOND_CANARY)
        path.write_bytes(data)
        report = scan_path(str(path), scan_binaries=True)
        self.assertEqual(report.coverage_status, "complete")
        finding = report.findings[0]
        self.assertEqual(finding.evidence.extraction["dex_string_index"], 1)
        self.assertEqual(finding.evidence.byte_offset, data.index(SECOND_CANARY))
        self.assertNotIn(SECOND_CANARY.decode(), json.dumps(report.to_dict()))

    def test_model_is_additive_private_and_replayable_on_local_and_packaged_text(self):
        candidate = "J9f!" + "R3c9Wk2BhTxq"
        path = self.root / "app.txt"
        path.write_text(f'db_password = "{candidate}"\napi_token = "{SECOND_CANARY.decode()}"\n')
        archive = self.root / "release.apk"
        with zipfile.ZipFile(archive, "w") as zf:
            zf.write(path, "assets/app.txt")
        with patch("socket.socket.connect", side_effect=AssertionError("unexpected connection")):
            for command, target in [("local", path), ("inspect", archive)]:
                args = [command, str(target), "--json"]
                code, out, _ = self.cli(*args)
                self.assertEqual(code, 2)
                before = json.loads(out)["findings"]
                self.assertEqual([f["detector_id"] for f in before], ["leak.github_pat"])
                code, out, err = self.cli(*args, "--context-model")
                self.assertEqual(code, 2)
                self.assertNotIn(candidate, out + err)
                report = json.loads(out)
                self.assertIn("--context-model", report["retest_command"])
                self.assertEqual(report["scan_manifest"]["options"]["context_model"], "keyleak-gbt-v4")
                known, extra = report["findings"]
                self.assertEqual((known["detector_id"], known["severity"]),
                                 ("leak.github_pat", before[0]["severity"]))
                self.assertEqual((extra["detector_id"], extra["severity"], extra["validation_status"]),
                                 ("leak.context_credential", "medium", "lead"))
                self.assertEqual(extra["evidence"]["line"], 1)
                self.assertRegex(extra["evidence"]["snippet"], r"^\[redacted:[a-f0-9]{8}\]$")

    def test_model_ignores_references_and_placeholders_and_requires_leak_pack(self):
        path = self.root / "settings.js"
        path.write_text('const token = process.env.SERVICE_TOKEN;\napi_key = "your_key_here"\n'
                        'apiKey = "process.env.API_KEY"\nbuildCode = 2025\nstatus_code = 4040\n'
                        'postalCode = 94043\npin = "0000"\n')
        self.assertEqual(self.cli("local", str(path), "--context-model", "--fail-on", "medium")[0], 0)
        self.assertEqual(self.cli("local", str(path), "--context-model", "--packs", "appsec")[0], 1)

    def test_context_stage_recovers_a_declined_literal_but_respects_its_role(self):
        import random
        import string
        from keyleak.context_model import model_matches, weights

        value = "".join(random.Random(3).choices(string.ascii_letters + string.digits, k=18))
        text = "temporary access token => " + value
        first, context, _ = weights()
        with patch("keyleak.context_model.weights", return_value=(first, [], [])):
            self.assertFalse(list(model_matches(text, None, [])))
        start = text.index(value)
        with patch("keyleak.context_model.weights", return_value=(first, context, [])):
            self.assertEqual([m.span() for m in model_matches(text, None, [])], [(start, len(text))])
        self.assertEqual([m.span() for m in model_matches(text, None, [])], [(start, len(text))])
        self.assertFalse(list(model_matches(text, None, [(start, len(text))])))
        for label in ("build revision", "request_id", "public key", "access token ID",
                      "password reset for unrelated record", "token\nreference",
                      "# Example only for integration and deployment documentation\naccess token"):
            self.assertFalse(list(model_matches(f"{label} => {value}", None, [])))
        for suffix in ("/segment", ".segment", "@host.invalid", "=="):
            self.assertNotIn((start, len(text)), [m.span() for m in model_matches(text + suffix, None, [])])
        rng = random.Random(2)
        parts = ["".join(rng.choices(string.ascii_letters + string.digits, k=n)) for n in (9, 14, 16)]
        identifier = parts[0] + "_" + parts[1] + "-" + parts[2]
        unrelated = f"const options = new Map([['{identifier}', 'password_required']]);"
        self.assertFalse(list(model_matches(unrelated, None, [])))

    def test_hybrid_replays_the_selected_model_and_preserves_native_findings(self):
        value = "Z9eMi53" + "kj18nq4TRT"
        path = self.root / "job.txt"
        path.write_text(f'login("carl", "{value}")\nclient.password(keyring.get("{SECOND_CANARY.decode()}"))')
        archive = self.root / "bundle.zip"
        with zipfile.ZipFile(archive, "w") as zf:
            zf.write(path, "assets/job.txt")
        for command, source in (("local", path), ("inspect", archive)):
            code, out, err = self.cli(command, str(source), "--hybrid-model", "--json")
            self.assertEqual(code, 2)
            self.assertNotIn(value, out + err)
            report = json.loads(out)
            self.assertIn("--hybrid-model", report["retest_command"])
            self.assertNotIn("--context-model", report["retest_command"])
            self.assertEqual(report["scan_manifest"]["options"]["context_model"], "keyleak-hybrid-v1")
            self.assertCountEqual([(f["detector_id"], f["evidence"]["line"]) for f in report["findings"]],
                                  [("leak.context_credential", 1), ("leak.github_pat", 2)])

    def test_hybrid_defers_uncertainty_and_respects_provider_scope(self):
        from keyleak.context_model import model_matches

        value = "Z9eMi53" + "kj18nq4TRT"
        bound = f'login("carl", "{value}")'
        lookup = f'client.password(keyring.get("{value}"))'
        unclear = f'token available nearby "{value}"'

        def spans(text, **kwargs):
            return [m.span() for m in model_matches(text, None, [], hybrid=True, **kwargs)]

        with patch("keyleak.context_model.weights", return_value=([], [], [-10])):
            self.assertEqual(spans(bound), [(bound.index(value), bound.index(value) + len(value))])
            self.assertEqual(spans(bound, provider_formats=True), [])
            self.assertEqual(spans(unclear), [])
        with patch("keyleak.context_model.weights", return_value=([], [], [10])):
            self.assertIn((unclear.index(value), unclear.index(value) + len(value)), spans(unclear))
        self.assertTrue(list(model_matches(lookup, None, [])))
        self.assertEqual(spans(lookup), [])

    def test_role_scores_require_strong_evidence_and_cannot_override_rule_matches(self):
        from keyleak.context_model import model_matches

        value = "J9f!" + "R3c9Wk2BhTxq"
        text = "token: " + value
        target = (text.index(value), len(text))
        for score, expected in [(3.99, []), (4, [target])]:
            with patch("keyleak.context_model.weights", return_value=([], [], [score])):
                self.assertEqual([m.span() for m in model_matches(text, None, [])], expected)
                self.assertFalse(list(model_matches(text, None, [target])))
                self.assertFalse(list(model_matches(text, None, [], provider_formats=True)))
        for score, retained in [(-4, True), (-4.01, False)]:
            with patch("keyleak.context_model.weights", return_value=([10], [], [score])):
                self.assertEqual([m.span() for m in model_matches(text, None, [])], [target])
                ambiguous = "file " + text
                self.assertEqual(bool(list(model_matches(ambiguous, None, []))), retained)

    def test_model_reports_one_complete_literal_including_punctuation_and_padding(self):
        for field, literal in [("password", "Xt9kiHs" + ":^,;" + "bKchm2D"),
                               ("client_secret", "aaEGStxpRkjjWs57" + "GrgfWxkmPnlh4+/Rgyu7KtVasr==")]:
            with self.subTest(field=field):
                text = f'"{field}": "{literal}"'
                findings = scan_text(text, "stdin", [CONTEXT_CREDENTIAL], run_salt=b"unit",
                                     byte_offset_base=0, byte_offset_width=1)
                self.assertEqual(len(findings), 1)
                evidence = findings[0].evidence
                self.assertEqual((evidence.byte_offset, evidence.byte_length), (text.index(literal), len(literal)))
                self.assertEqual(evidence.snippet, redact_value(literal, run_salt=b"unit"))
                self.assertNotIn(literal, json.dumps(findings[0].to_dict()))

    def test_model_does_not_promote_environment_lookups_or_generic_keys(self):
        for expression in ('password="$SERVICE_PASSWORD"', 'password="%SERVICE_PASSWORD%"',
                           'password=os.getenv("AUTH_SERVICE_KEY_2")', 'postal_code="123-456"',
                           'cache_key="Xt9kiHs:^,;bKchm2D"'):
            with self.subTest(expression=expression):
                self.assertFalse(scan_text(expression, "stdin", [CONTEXT_CREDENTIAL]))

    def test_model_preserves_original_positions_when_scoring_structured_literals(self):
        value = 'Jh3Qg7' + 'Pz2WTKxd54Qu8'
        for template in ('settings["db_password"] = "{}"', 'const dbPassword: string = "{}"',
                         'client.setPassword("{}")', 'prefs.putString("auth_token", "{}")',
                         'cache.secret={}==', '<mysqlPassword>{}</mysqlPassword>',
                         'registry.setProperty("api_token", "{}")', 'fallback.secret_key ??= "{}"',
                         'prefs.set("{}", forKey:"uploadSecret")', '<add key="provider_token" value="{}" />',
                         'builder.withPassword("""{}""")', 'options{{"api_token"}} = "{}"',
                         'Contraseña: {}', 'Passwort: {}', 'Mot de passe: {}', 'Wachtwoord is “{}”.',
                         'Senha: «{}».', 'Hasło: {}.', '비밀번호: 「{}」', 'Kata sandi adalah "{}"',
                         'Heslo: {}', 'Salasana: {}', 'Mật khẩu: {}', 'पासवर्ड “{}”', 'كلمة المرور: «{}»'):
            with self.subTest(template=template):
                text = template.format(value)
                literal = value + '==' if template.endswith('==') else value
                found = scan_text(text, "stdin", [CONTEXT_CREDENTIAL], run_salt=b"unit",
                                  byte_offset_base=0, byte_offset_width=1)
                self.assertEqual(len(found), 1)
                evidence = found[0].evidence
                self.assertEqual((evidence.byte_offset, evidence.byte_length), (text.index(value), len(literal)))
                self.assertEqual(evidence.redacted_value, redact_value(literal, run_salt=b"unit"))
        for text in ('const password: string = "process.env.PASSWORD_2"', 'auth_token=import.meta.env.ABCD_2',
                     '<password>process.env.SERVICE_KEY_2</password>', 'Passwort: process.env.SERVICE_KEY_2',
                     f'config["publicKey"]="{value}"', f'<add key="client_id" value="{value}" />',
                     f'prefs.set("{value}", forKey:"uploadFolder")', 'mapping.secret_key ??= "process.env.DB_SECRET"'):
            self.assertFalse(scan_text(text, "stdin", [CONTEXT_CREDENTIAL]))

    def test_metadata_filter_only_suppresses_model_leads_on_the_bound_value(self):
        marker = 'Jh3Qg7' + 'Pz2WTKxd54Qu8'
        for text in (f'token job id {marker}', f'const cssToken: string = "{marker}"',
                     '<Translate i18nKey="panel.nav.auth.resetPassword" />',
                     f'credentials: {{schemaId: "{marker}"}}',
                     'db_password = %(WORKER_98DSJS_KEY)s'):
            self.assertFalse(scan_text(text, "stdin", [CONTEXT_CREDENTIAL]))
        text = f'credentialId = "{SECOND_CANARY.decode()}"\npassword = "{marker}"'
        hits = scan_text(text, "stdin", [*detectors_for_packs(["leak"]), CONTEXT_CREDENTIAL], run_salt=b"test")
        self.assertCountEqual([(f.detector_id, f.evidence.line) for f in hits],
                              [("leak.github_pat", 1), ("leak.context_credential", 2)])

    def test_focused_model_keeps_localized_passwords(self):
        from keyleak.context_model import model_matches

        literal = "Jh3Qg7" + "Pz2WTKxd54Qu8"
        for label in ("Senha", "비밀번호"):
            text = f"{label}: «{literal}»"
            folded = text.lower() if text.isascii() else None
            matches = list(model_matches(text, folded, [], provider_formats=True))
            self.assertEqual([match.span() for match in matches], [(len(label) + 3, len(text) - 1)])

    def test_provider_formats_require_explicit_install_before_network_access(self):
        with patch.dict("sys.modules", {"redact_secret": None}), patch("requests.Session.request", side_effect=AssertionError):
            code, out, err = self.cli("inspect", "npm:client", "--authorized", "--provider-formats")
        self.assertEqual((code, out), (1, ""))
        self.assertIn("keyleak-detector[formats]", err)

    def test_provider_formats_fill_gaps_without_duplicates_or_generic_alerts(self):
        extra = "B7pD2" + "FQ3rt4KxN6"
        password = "J9f!" + "R3c9Wk2BhTxq"
        github = SECOND_CANARY.decode()
        path = self.root / "app.txt"
        path.write_text(f"é {github}\n{extra}\npublic_key = noCredential17\n"
                        f'db_password = "{password}"\n', encoding="utf-8")
        apk = self.root / "release.apk"
        with zipfile.ZipFile(apk, "w") as zf:
            zf.write(path, "assets/app.txt")

        def scan(text):
            return [SimpleNamespace(detector=name, action="redact", confidence="high",
                                    start=text.index(value), end=text.index(value) + len(value))
                    for name, value in (("github-token", github), ("other-provider", extra),
                                        ("generic-token", "noCredential17"))]

        engine = SimpleNamespace(__version__="0.1.0-beta.15", scan=scan)
        with patch.dict("sys.modules", {"redact_secret": engine}):
            for command, target in (("local", path), ("inspect", apk)):
                code, out, err = self.cli(command, str(target), "--json", "--provider-formats", "--context-model")
                self.assertEqual(code, 2)
                self.assertNotIn(extra, out + err)
                self.assertNotIn(password, out + err)
                report = json.loads(out)
                self.assertIn("--provider-formats", report["retest_command"])
                self.assertEqual(report["scan_manifest"]["options"]["provider_formats"], "redact-secret==0.1.0b15")
                self.assertCountEqual([(f["detector_id"], f["evidence"]["line"]) for f in report["findings"]], [
                    ("leak.github_pat", 1), ("leak.provider_format", 2), ("leak.context_credential", 4),
                ])

    def test_format_checker_failure_retains_rules_and_fails_closed(self):
        path = self.root / "config.txt"
        path.write_bytes(SECOND_CANARY)

        def fail(text):
            raise ValueError(text)

        engine = SimpleNamespace(__version__="0.1.0-beta.15", scan=fail, SecretScanError=ValueError)
        with patch.dict("sys.modules", {"redact_secret": engine}):
            code, out, _ = self.cli("local", str(path), "--provider-formats", "--json")
            report = json.loads(out)
            self.assertEqual(report["findings"][0]["detector_id"], "leak.github_pat")
            self.assertEqual(report["coverage_status"], "incomplete")
            self.assertEqual(report["coverage"]["failed"], 1)
            self.assertEqual(report["scan_manifest"]["artifacts"][0]["status"], "partial")
            path.write_text("ordinary")
            self.assertEqual(self.cli("local", str(path), "--provider-formats")[0], 2)

    def test_model_finds_complete_passphrases_and_short_codes_without_disclosing_them(self):
        path = self.root / "notes.txt"
        sensitive = ["7835", "412 588", "purple willow ocean dance"]
        path.write_text(f'Your login PIN: {sensitive[0]}\notp = {sensitive[1]}\npassphrase: "{sensitive[2]}"\n')
        salt = b"model-test"
        with patch("keyleak.local_scanner.new_run_salt", return_value=salt):
            code, out, err = self.cli("local", str(path), "--context-model", "--json", "--fail-on", "medium")
        self.assertEqual(code, 2)
        findings = json.loads(out)["findings"]
        self.assertEqual([f["evidence"]["line"] for f in findings], [1, 2, 3])
        for value, finding in zip(sensitive, findings):
            self.assertEqual(finding["validation_status"], "lead")
            self.assertEqual(finding["evidence"]["snippet"], redact_value(value, run_salt=salt))
            self.assertNotIn(value, err)

    def test_text_filter_keeps_provider_matches_and_custom_rules(self):
        detectors = detectors_for_packs(["leak"])
        custom = Detector("github_pat", "CustomValue42", "medium", "Fixture", "Remove", ["text"])
        for sample in [*KEYS.values(), "CustomValue42", "IntrospectıonQuery", "uses: owner/action@v1"]:
            for text in (sample, "ordinary data\n" * 200 + sample):
                with self.subTest(case=len(text)):
                    with patch.dict("keyleak.local_scanner.REQUIRED_LITERALS", clear=True):
                        expected = scan_text(text, "bundle.js", [*detectors, custom], run_salt=b"test")
                    self.assertTrue(expected)
                    self.assertEqual(scan_text(text, "bundle.js", [*detectors, custom], run_salt=b"test"), expected)

    def test_binary_filter_matches_full_scan_including_custom_rules_and_padding(self):
        detectors = detectors_for_packs(["leak"])
        payload = b"\0".join(value.encode() for value in KEYS.values())
        payload += b"\0IntrospectionQuery\0" + b"\0" * 1200
        payload += SECOND_CANARY.decode().encode("utf-32-be") + b"\0" * 1200
        options = {"run_salt": b"comparison"}
        filtered = scan_binary_bytes(payload, "sample.bin", detectors, **options)
        with patch("keyleak.binary_scanner._MARKED_DETECTORS", set()):
            reference = scan_binary_bytes(payload, "sample.bin", detectors, **options)
        self.assertTrue(reference)
        self.assertEqual(filtered, reference)
        custom = Detector("custom", "OpaqueValue42", "medium", "Fixture", "Remove the fixture", ["text"])
        self.assertEqual(len(scan_binary_bytes(b"OpaqueValue42", "app.bin", [custom])), 1)

    def test_bad_dex_offset_keeps_previous_findings_and_requires_review(self):
        path = self.root / "classes.dex"
        data = dex_fixture(SECOND_CANARY, b"ordinary")
        struct.pack_into("<I", data, 116, len(data))
        path.write_bytes(data)
        report = scan_path(str(path), scan_binaries=True)
        self.assertEqual(report.coverage_status, "incomplete")
        self.assertEqual(len(report.findings), 1)
        self.assertIn("DEX", str(report.extra["coverage"]["reasons"]))

    def test_binary_past_ten_mib_preserves_wide_string_offset(self):
        path = self.root / "release.so"
        offset = 10 * 1024 * 1024 + 3
        with path.open("wb") as binary:
            binary.seek(offset)
            binary.write(SECOND_CANARY.decode().encode("utf-32-le"))
        code, out, _ = self.cli("inspect", str(path), "--json")
        report = json.loads(out)
        self.assertEqual(code, 2)
        self.assertEqual(report["coverage_status"], "complete")
        self.assertEqual(report["findings"][0]["evidence"]["byte_offset"], offset)
        with path.open("ab") as binary:
            binary.truncate(32 * 1024 * 1024 + 1)
        code, out, _ = self.cli("inspect", str(path), "--json")
        self.assertEqual(code, 2)
        self.assertEqual(json.loads(out)["coverage_status"], "incomplete")

    def test_apk_reports_multidex_and_unsupported_members(self):
        apk = self.root / "release.apk"
        with zipfile.ZipFile(apk, "w") as zf:
            zf.writestr("classes.dex", dex_fixture(b"ordinary"))
            zf.writestr("classes2.dex", dex_fixture(SECOND_CANARY))
            zf.writestr("resources.arsc", b"\0unsupported")
        code, out, _ = self.cli("inspect", str(apk), "--json")
        report = json.loads(out)
        self.assertEqual(code, 2)
        self.assertEqual(report["coverage_status"], "incomplete")
        self.assertEqual(report["findings"][0]["source"], f"{apk}!/classes2.dex")
        self.assertEqual(report["input_artifact"]["sha256"], hashlib.sha256(apk.read_bytes()).hexdigest())

    def test_zip_packages_scan_embedded_config_and_reject_unsafe_paths(self):
        for suffix in ("whl", "jar", "war", "ear", "aar", "aab", "nupkg", "vsix", "xpi"):
            with self.subTest(package=suffix):
                release = self.root / f"release.{suffix}"
                with zipfile.ZipFile(release, "w") as zf:
                    zf.writestr("config/app.properties", b"credential=" + SECOND_CANARY)
                    zf.writestr("../escaped.txt", b"must stay inside")
                code, out, _ = self.cli("inspect", str(release), "--json")
                report = json.loads(out)
                self.assertEqual(code, 2)
                self.assertEqual(report["coverage_status"], "incomplete")
                self.assertEqual(report["findings"][0]["source"], f"{release}!/config/app.properties")
                self.assertFalse((self.root / "escaped.txt").exists())

    def test_nested_jar_in_android_library_preserves_source_and_complete_coverage(self):
        inner = io.BytesIO()
        with zipfile.ZipFile(inner, "w") as jar:
            jar.writestr("release.properties", b"value=" + SECOND_CANARY)
        release = self.root / "app.aar"
        with zipfile.ZipFile(release, "w") as aar:
            aar.writestr("libs/inner.JAR", inner.getvalue())
        code, out, _ = self.cli("inspect", str(release), "--json")
        report = json.loads(out)
        self.assertEqual(code, 2)
        self.assertEqual(report["coverage_status"], "complete")
        self.assertEqual(report["findings"][0]["source"], f"{release}!/libs/inner.JAR!/release.properties")
        self.assertEqual(report["scan_manifest"]["archives"][0]["status"], "expanded")

    def package(self):
        marker = self.root / "executed"
        manifest = {"scripts": {"postinstall": f"touch {marker}"}}
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as tf:
            for name, data in [("package.json", json.dumps(manifest).encode()),
                               ("dist/app.js", b'const token = "' + SECOND_CANARY + b'";')]:
                member = tarfile.TarInfo("package/" + name)
                member.size = len(data)
                tf.addfile(member, io.BytesIO(data))
        return buf.getvalue()

    def test_local_npm_tarball_scans_dist_without_install_or_network(self):
        path = self.root / "build.tgz"
        path.write_bytes(self.package())
        with patch("requests.Session.request", side_effect=AssertionError):
            code, out, _ = self.cli("inspect", str(path))
        self.assertEqual(code, 2)
        self.assertIn("build.tgz!/package/dist/app.js", out)
        self.assertIn("Static extraction", out)
        self.assertFalse((self.root / "executed").exists())

    def test_unpacked_package_includes_nested_dist_and_clean_file_has_bounded_verdict(self):
        path = self.root / "package" / "dist" / "app.js"
        path.parent.mkdir(parents=True)
        path.write_bytes(SECOND_CANARY)
        self.assertEqual(self.cli("inspect", str(self.root))[0], 2)
        path.write_text("const port = 8000;")
        code, out, _ = self.cli("inspect", str(path))
        self.assertEqual(code, 0)
        self.assertIn("NO FINDINGS IN SELECTED CHECKS", out)
        self.assertIn("runtime-constructed", out)

    def response(self, body, status=200):
        response = requests.Response()
        response.status_code = status
        response.raw = io.BytesIO(body)
        return response

    def metadata(self, data):
        integrity = "sha512-" + base64.b64encode(hashlib.sha512(data).digest()).decode()
        return self.response(json.dumps({
            "name": "@team/client", "version": "1.2.3", "dist": {
                "tarball": "https://registry.npmjs.org/@team/client/-/client-1.2.3.tgz",
                "integrity": integrity,
            },
        }).encode())

    @patch("keyleak.net_guard.url_block_reason", return_value=None)
    @patch("requests.Session.request")
    def test_registry_pins_scoped_package_and_does_not_report_scratch_paths(self, request, guard):
        data = self.package()
        request.side_effect = [self.metadata(data), self.response(data)]
        code, out, _ = self.cli("inspect", "npm:@team/client", "--authorized", "--json")
        self.assertEqual(code, 2)
        report = json.loads(out)
        self.assertEqual(report["target"], "npm:@team/client@1.2.3")
        self.assertEqual(report["findings"][0]["source"], "npm:@team/client@1.2.3!/package/dist/app.js")
        self.assertIn("npm:@team/client@1.2.3", report["retest_command"])
        self.assertIn("--authorized", report["retest_command"])
        self.assertEqual(request.call_count, 2)
        self.assertTrue(all(not call.kwargs["allow_redirects"] for call in request.call_args_list))
        self.assertFalse((self.root / "executed").exists())

    @patch("keyleak.net_guard.url_block_reason", return_value=None)
    @patch("requests.Session.request")
    def test_redirect_or_tampered_tarball_never_reaches_scanner(self, request, guard):
        for replies in [[self.response(b"", 302)], [self.metadata(b"expected"), self.response(self.package())]]:
            request.side_effect = replies
            code, out, err = self.cli("inspect", "npm:@team/client@1.2.3", "--authorized")
            self.assertEqual((code, out), (1, ""))
            self.assertTrue(err)

    @patch("keyleak.net_guard.url_block_reason", return_value=None)
    @patch("requests.Session.send")
    def test_registry_honors_proxy_and_stream_limit_without_content_length(self, send, guard):
        data = self.package()
        send.side_effect = [self.metadata(data), self.response(data)]
        proxy = "http://127.0.0.1:8181"
        with patch("keyleak.inspect.MAX_PACKAGE_BYTES", len(data) - 1):
            code, out, err = self.cli("--proxy", proxy, "inspect", "npm:@team/client", "--authorized")
        self.assertEqual((code, out), (1, ""))
        self.assertIn("size limit", err)
        self.assertEqual(send.call_count, 2)
        for call in send.call_args_list:
            self.assertEqual(call.kwargs["proxies"]["https"], proxy)

    @patch("keyleak.net_guard.url_block_reason", return_value=None)
    @patch("requests.Session.request")
    def test_version_mismatch_or_external_tarball_is_rejected_before_download(self, request, guard):
        for url, version in [("https://example.org/x.tgz", "1.2.3"), ("https://registry.npmjs.org/x/-/x-1.2.4.tgz", "1.2.4")]:
            request.reset_mock()
            request.return_value = self.response(json.dumps({
                "name": "x", "version": version, "dist": {"tarball": url, "integrity": "sha512-invalid"},
            }).encode())
            self.assertEqual(self.cli("inspect", "npm:x@1.2.3", "--authorized")[0], 1)
            request.assert_called_once()

    def test_explicit_online_permission_is_required_before_any_request(self):
        with patch("requests.Session.request", side_effect=AssertionError), patch("keyleak.cli.install_socket_block"):
            for args in [("inspect", "npm:client"), ("--offline", "inspect", "npm:client", "--authorized"),
                         ("inspect", "npm:../client", "--authorized"), ("inspect", "https://example.org/app.apk")]:
                self.assertEqual(self.cli(*args)[0], 1)
