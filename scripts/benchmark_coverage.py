"""Check synthetic provider placements through the offline guard and inspect APIs."""

import io
import json
import sys
import tempfile
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from keyleak.guard import guard_stream
from keyleak.inspect import inspect_artifact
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
    print(json.dumps({"guard": stream_counts(), "inspect": package_counts()}, sort_keys=True, indent=2))
