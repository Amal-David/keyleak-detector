"""Check synthetic provider placements through the offline guard and inspect APIs."""

import base64
import io
import json
import random
import string
import sys
import tempfile
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from keyleak.detectors import find_detector, redact_secrets
from keyleak.guard import guard_stream
from keyleak.inspect import inspect_artifact
from keyleak.local_scanner import scan_text
from keyleak.redaction import new_run_salt
from tests.test_binary_scanner import SECOND_CANARY
from tests.test_detection_accuracy import KEYS


def stream_counts():
    results = {}
    color = "\x1b[1;31m"
    expected = {(line, "leak." + name) for line, name in enumerate(KEYS, 1)}
    for name, render in (
        ("plain", lambda value: value),
        ("wrapped", lambda value: color + value + "\x1b[0m"),
        ("split", lambda value: value[:4] + color + value[4:]),
    ):
        body = "\n".join(map(render, KEYS.values()))
        output = io.StringIO()
        status = guard_stream(io.BytesIO(body.encode()), output, context_model=False,
                              provider_formats=False, fail_on="high")
        if status not in (0, 2) or any(value in output.getvalue() for value in KEYS.values()):
            raise RuntimeError("Unexpected guard status or unmasked output")
        *events, summary = map(json.loads, output.getvalue().splitlines())
        if summary["coverage"] != "complete" or summary["lines"] != len(expected):
            raise RuntimeError("Incomplete stream scan")
        hits = {(e["line"], e["detector_id"]) for e in events} & expected
        results[name] = dict(hits=len(hits), targets=len(expected), other_alerts=len(events) - len(hits))
    return results


def bearer_counts():
    rng = random.Random(1273)
    detector = find_detector("bearer_token")
    salt = new_run_salt()
    targets = exact = masked = 0
    controls = [
        "Bearer token is managed by the UI.", "Bearer $" + "{SERVICE_TOKEN}",
        "Bearer ./assets/components/index.js", "Bearer /assets/components/index.js",
        "Bearer " + "./" * 20, "Bearer " + "*" * 32, "Bearer [REDACTED]",
        "Bearer /var/out/shared/file.txt", "Bearer path/to/application/secrets.json",
    ]
    for _ in range(16):
        value = "".join(rng.choices(string.ascii_letters + string.digits, k=40))
        values = [value + tail for tail in ("", "==", ".==", "-", "~", "/")]
        values += [value[:n] + c + value[n:] for n, c in (
            (11, "-"), (11, "+"), (13, "/"), (9, "~"), (23, "/"), (23, "+"), (23, "~"),
        )]
        values += [base64.b64encode(rng.randbytes(32)).decode(), base64.urlsafe_b64encode(rng.randbytes(31)).decode()]
        for literal in values:
            for prefix, suffix in (("Authorization: ", "\r\n"), ('{"Authorization":"', '"}'), ("λ Auth: ", "; next")):
                text = prefix + "Bearer " + literal + suffix
                hits = scan_text(text, "stdin", [detector], run_salt=salt, byte_offset_base=0, byte_offset_width=1)
                targets += 1
                exact += any(f.evidence.byte_offset == len(prefix) + 7 and f.evidence.byte_length == len(literal)
                             for f in hits)
                masked += redact_secrets(text, {detector.canonical_id}) == prefix + "[redacted]" + suffix
        controls.extend(("X-Correlation-Id: " + value, "Bearer pk_" + value, "Bearer https://api.invalid/jobs/" + value))
    alarms = sum(bool(scan_text(text, "stdin", [detector], run_salt=salt)) for text in controls)
    return dict(targets=targets, exact=exact, masked=masked, controls=len(controls), alarms=alarms)


def package_counts():
    paths = {
        "package/node_modules/app/package.json", "node_modules/app/dist/.env.production",
        "package/node_modules/app/node_modules/lib/LICENSE", "dist/users.html",
        "dist/dist/tools.properties", "package/dist/assets/settings.json", "dist/node_modules/app/.npmrc",
        "package/node_modules/app/client.js.map", "package/node_modules/app/src/app.js",
        "extension/lib/patterns.js", "prefix-extension/lib/detector-info.js", "package/.pytest_cache/state.json",
        "package/.git/config", "package/.keyleak/state.txt", "package/venv/notes.yaml",
        "package/__pycache__/manifest.json", "package/.hg/config", "assets/users.html",
    }
    with tempfile.TemporaryDirectory() as tmp:
        archive = Path(tmp) / "release.zip"
        with zipfile.ZipFile(archive, "w") as release:
            release.writestr("license.txt", "ordinary")
            for name in sorted(paths):
                payload = {"value": SECOND_CANARY.decode()}
                if name.endswith(".map"):
                    payload.update(version=3, sources=["app.ts"], sourcesContent=["export {}"])
                release.writestr(name, json.dumps(payload))
        report = inspect_artifact(str(archive), authorized=False, offline=True, proxy=None)
        if SECOND_CANARY.decode() in json.dumps(report.to_dict()):
            raise RuntimeError("Unmasked report")
        hits = {f.source.split("!/")[-1] for f in report.findings if f.detector_id == "leak.github_pat"} & paths
        return dict(hits=len(hits), targets=len(paths), other_alerts=len(report.findings) - len(hits),
                    coverage=report.coverage_status)


if __name__ == "__main__":
    print(json.dumps({"guard": stream_counts(), "inspect": package_counts(), "bearer": bearer_counts()},
                     sort_keys=True, indent=2))
