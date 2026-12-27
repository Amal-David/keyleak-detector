"""Static inspection of one local artifact or authorized public npm release."""

import base64
import hashlib
import json
import re
import shlex
import tempfile
from pathlib import Path
from urllib.parse import quote

import requests

from .archive_scanner import BINARY_ARCHIVE_SUFFIXES, scan_archive_report
from .local_scanner import scan_path
from .models import ContextModel, ScanReport
from .net_guard import SSRFBlocked, guarded_request
from .proxy import requests_proxies


REGISTRY = "https://registry.npmjs.org"
MAX_METADATA_BYTES = 2 * 1024 * 1024
MAX_PACKAGE_BYTES = 100 * 1024 * 1024
VERSION = r"[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?"
NPM_SPEC = re.compile(rf"npm:(@[a-z0-9~-][a-z0-9._~-]*/)?([a-z0-9~-][a-z0-9._~-]*)(?:@({VERSION}|latest))?")


class InspectionError(ValueError):
    pass


def _registry_chunks(session, url, limit):
    with guarded_request("GET", url, session=session, allow_private=False, follow_redirects=False,
                         stream=True, timeout=(5, 20), headers={"Accept-Encoding": "identity"}) as response:
        if response.status_code != 200:
            raise InspectionError(f"npm registry returned HTTP {response.status_code}")
        if response.headers.get("Content-Encoding", "identity").lower() != "identity":
            raise InspectionError("Unexpected npm response encoding")
        for chunk in response.iter_content(chunk_size=64 * 1024):
            limit -= len(chunk)
            if limit < 0:
                raise InspectionError("npm response exceeds size limit")
            yield chunk


def _download_npm(target: str, archive: Path, proxy: str | None) -> str:
    match = NPM_SPEC.fullmatch(target)
    if not match or len(target) > 300:
        raise InspectionError("Expected npm:name or npm:@scope/name with an optional exact version")
    scope, package, requested = match.groups()
    name = (scope or "") + package
    url = f"{REGISTRY}/{quote(name, safe='@')}/{requested or 'latest'}"
    with requests.Session() as session:
        session.trust_env = False
        session.proxies = requests_proxies(proxy) or {}
        metadata = json.loads(b"".join(_registry_chunks(session, url, MAX_METADATA_BYTES)))
        if not isinstance(metadata, dict) or metadata.get("name") != name:
            raise InspectionError("Unexpected npm package identity")
        version = metadata.get("version")
        if (not isinstance(version, str) or len(version) > 80 or not re.fullmatch(VERSION, version)
                or requested not in (None, "latest", version)):
            raise InspectionError("Unexpected npm release version")
        dist = metadata.get("dist")
        tarball = f"{REGISTRY}/{name}/-/{package}-{version}.tgz"
        if not isinstance(dist, dict) or dist.get("tarball") != tarball:
            raise InspectionError("Expected a canonical npm registry tarball")
        integrity = dist.get("integrity")
        if not isinstance(integrity, str) or not integrity.startswith("sha512-"):
            raise InspectionError("Missing npm SHA-512 integrity metadata")
        digest = hashlib.sha512()
        with archive.open("xb") as output:
            for chunk in _registry_chunks(session, tarball, MAX_PACKAGE_BYTES):
                digest.update(chunk)
                output.write(chunk)
        if integrity != "sha512-" + base64.b64encode(digest.digest()).decode("ascii"):
            raise InspectionError("npm tarball failed SHA-512 verification")
    return f"npm:{name}@{version}"


def inspect_artifact(target: str, *, authorized: bool, offline: bool, proxy: str | None,
                     context_model: bool | ContextModel = False, provider_formats: bool = False,
                     fail_on: str = "high") -> ScanReport:
    options = dict(profile="launch-gate", scan_binaries=True, context_model=context_model,
                   provider_formats=provider_formats)
    if target.startswith("npm:"):
        if offline:
            raise InspectionError("Use a local .tgz with --offline")
        if not authorized:
            raise InspectionError("npm inspection requires --authorized for a package you may inspect")
        with tempfile.TemporaryDirectory() as tmp:
            archive = Path(tmp) / "package.tgz"
            try:
                release = _download_npm(target, archive, proxy)
            except (requests.RequestException, SSRFBlocked, json.JSONDecodeError) as exc:
                raise InspectionError("Unable to retrieve npm release from the public registry") from exc
            report = scan_archive_report(archive, packaged=True, source=release, **options)
            report.extra["input_artifact"]["kind"] = "npm"
    else:
        path = Path(target).expanduser()
        if path.is_symlink() or not (path.is_file() or path.is_dir()):
            raise InspectionError("Expected a local file, directory or npm: package")
        if path.is_dir() or path.name.lower().endswith(BINARY_ARCHIVE_SUFFIXES):
            report = scan_archive_report(path, packaged=True, **options)
        else:
            report = scan_path(str(path), **options)
    report.scan_mode = "inspect"
    command = ["keyleak"]
    if offline:
        command.append("--offline")
    command.extend(["inspect", report.target, "--fail-on", fail_on])
    if context_model:
        command.append(ContextModel(report.extra["scan_manifest"]["options"]["context_model"]).flag)
    if provider_formats:
        command.append("--provider-formats")
    if target.startswith("npm:"):
        command.append("--authorized")
    report.retest_command = shlex.join(command)
    return report
