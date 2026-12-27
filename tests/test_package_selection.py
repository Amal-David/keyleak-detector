"""Release contents and local source trees have different selection policies."""

import hashlib
import io
import json
import os
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

from keyleak.archive_scanner import scan_archive
from keyleak.inspect import inspect_artifact
from keyleak.local_scanner import scan_path
from tests.test_binary_scanner import SECOND_CANARY
from tests.test_detection_accuracy import _write


class PackageSelectionTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.archive = self.root / "release.zip"

    def inspect(self, path):
        with patch("socket.socket.connect", side_effect=AssertionError("unexpected network access")):
            return inspect_artifact(str(path), authorized=False, offline=True, proxy=None)

    def test_inspect_scans_shipped_text_in_bundled_dependencies_and_builds(self):
        paths = (
            "package/node_modules/dep/package.json", "node_modules/dep/dist/.env.production",
            "dist/index.html", "dist/node_modules/dep/.npmrc", "node_modules/dep/app.js.map",
            "package/dist/settings.properties", "extension/lib/patterns.js",
        )
        for name in paths:
            payload = {"value": SECOND_CANARY.decode()}
            if name.endswith(".map"):
                payload.update(version=3, sources=["app.ts"], sourcesContent=["export {}"])
            _write(self.root, name, json.dumps(payload))

        local = scan_path(str(self.root), scan_node_modules=True, scan_dist=True)
        self.assertFalse(local.findings)
        directory = self.inspect(self.root)
        with zipfile.ZipFile(self.archive, "w") as zf:
            for name in paths:
                zf.write(self.root / name, name)
        for report, prefix in ((directory, f"{self.root}/"), (self.inspect(self.archive), f"{self.archive}!/")):
            self.assertEqual(report.coverage_status, "complete")
            self.assertCountEqual([f.source for f in report.findings if f.detector_id == "leak.github_pat"],
                                  [prefix + name for name in paths])
            self.assertNotIn(SECOND_CANARY.decode(), json.dumps(report.to_dict()))

    def test_only_extracted_releases_include_project_metadata_and_nested_containers(self):
        nested = io.BytesIO()
        with zipfile.ZipFile(nested, "w") as jar:
            jar.writestr("app.properties", SECOND_CANARY)
        with zipfile.ZipFile(self.archive, "w") as zf:
            zf.writestr("readme.txt", "ordinary")
            zf.writestr(".git/config", SECOND_CANARY)
            zf.writestr("package/.venv/lib.jar", nested.getvalue())
        report = self.inspect(self.archive)
        self.assertEqual(report.coverage_status, "complete")
        self.assertCountEqual([f.source for f in report.findings], [
            f"{self.archive}!/.git/config", f"{self.archive}!/package/.venv/lib.jar!/app.properties",
        ])
        self.assertEqual(report.extra["inventory"]["containers"], 1)
        self.assertFalse(scan_archive(str(self.archive), scan_binaries=True)["report"]["findings"])

    def test_nested_dist_and_bundled_text_obey_existing_limits_and_keep_earlier_hits(self):
        with zipfile.ZipFile(self.archive, "w") as zf:
            for folder in ("package/dist", "package/node_modules/dep"):
                zf.writestr(folder + "/a.json", SECOND_CANARY)
                zf.writestr(folder + "/b.json", SECOND_CANARY)
        for setting, limit in (("MAX_OPT_IN_FILES", 1), ("MAX_OPT_IN_BYTES", len(SECOND_CANARY))):
            with self.subTest(setting=setting), patch("keyleak.local_scanner." + setting, limit):
                report = self.inspect(self.archive)
                self.assertEqual(report.coverage_status, "incomplete")
                self.assertEqual(report.extra["coverage"]["skipped"], 2)
                self.assertCountEqual([f.source for f in report.findings], [
                    f"{self.archive}!/package/dist/a.json", f"{self.archive}!/package/node_modules/dep/a.json",
                ])

    def test_archive_labels_are_redacted_without_changing_snapshot_digests(self):
        token = SECOND_CANARY.decode()
        archive = self.root / (token + ".zip")
        nested = io.BytesIO()
        with zipfile.ZipFile(nested, "w") as jar:
            jar.writestr("app.properties", b"AKIA" + b"1234567890ABCDEF")
        with zipfile.ZipFile(archive, "w") as zf:
            zf.writestr(token + ".jar", nested.getvalue())
        report = self.inspect(archive)
        self.assertEqual(len(report.findings), 1)
        self.assertEqual(report.extra["input_artifact"]["sha256"], hashlib.sha256(archive.read_bytes()).hexdigest())
        record = report.extra["scan_manifest"]["archives"][0]
        self.assertEqual(record["sha256"], hashlib.sha256(nested.getvalue()).hexdigest())
        for label in (report.target, report.retest_command, report.extra["input_artifact"]["source"], record["source"]):
            self.assertNotIn(token, label)
            self.assertIn("[redacted]", label)

    @unittest.skipUnless(hasattr(os, "mkfifo"), "requires named pipes")
    def test_unpacked_inspection_does_not_open_named_pipes(self):
        os.mkfifo(self.root / "config.json")
        os.mkfifo(self.root / "lib.jar")
        with patch.object(Path, "open", side_effect=AssertionError("opened a pipe")):
            report = self.inspect(self.root)
        self.assertEqual(report.coverage_status, "incomplete")
        self.assertEqual(report.extra["coverage"]["skipped"], 2)
        self.assertEqual(report.extra["scan_manifest"]["archives"][0]["status"], "unreadable")
