"""Generate offline integration examples and verify their report semantics.

Run with the Python environment containing KeyLeak. The output directory must
not already exist. All input content and the fingerprint key are synthetic.
This does not run ARTEX, DefectDojo, or a provider validation request.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys

from keyleak import __version__
from keyleak.diff import load_report
from keyleak.models import Evidence, Finding, ScanReport, build_coverage
from keyleak.reporting import format_json, format_sarif


# Intentionally fabricated, public demonstration data. Never use the example
# fingerprint key for real findings. Construct the sample to avoid confusing
# repository secret scanners with a literal provider credential.
SAMPLE_VALUE = "sk-proj-" + "AbCdEf1234567890GhIjKlMnOpQrStUvWxYz9876543210"
EXAMPLE_FINGERPRINT_KEY = "public-synthetic-integration-example-only"
CLI = [sys.executable, "-I", "-m", "keyleak.cli"]


def require(condition: bool, message: str) -> None:
    if not condition:
        raise RuntimeError(message)


def run_cli(arguments: list[str], expected_exit: int, salt: str = "00") -> ScanReport:
    env = dict(
        os.environ,
        KEYLEAK_FINDING_FINGERPRINT_KEY=EXAMPLE_FINGERPRINT_KEY,
        KEYLEAK_REDACTION_SALT_HEX=salt * 32,
    )
    result = subprocess.run(
        CLI + ["--offline", "--no-default-suppressions"] + arguments + ["--json"],
        env=env, text=True, capture_output=True, timeout=60, check=False,
    )
    require(result.returncode == expected_exit,
            f"Expected CLI exit {expected_exit}, received {result.returncode}.")
    require(SAMPLE_VALUE not in result.stdout, "Raw sample appeared in a report.")
    report = ScanReport.from_dict(json.loads(result.stdout))
    require(report.scanner_version == __version__,
            "CLI and report helper package versions differ; use one installed KeyLeak environment.")
    return report


def save_report(output: Path, name: str, report: ScanReport) -> None:
    (output / f"{name}.json").write_text(format_json(report) + "\n", encoding="utf-8")
    sarif_path = output / f"{name}.sarif"
    sarif_text = format_sarif(report)
    require(SAMPLE_VALUE not in sarif_text, "Raw sample appeared in SARIF.")
    sarif_path.write_text(sarif_text + "\n", encoding="utf-8")
    restored = load_report(sarif_path)
    require(restored.coverage_status == report.coverage_status,
            f"{name}: SARIF changed coverage.")
    require(restored.scanner_version == report.scanner_version,
            f"{name}: SARIF changed producer version.")
    expected = [(f.severity, f.validation_status, f.fingerprint) for f in report.findings]
    actual = [(f.severity, f.validation_status, f.fingerprint) for f in restored.findings]
    require(actual == expected, f"{name}: SARIF changed finding semantics.")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True, help="New output directory.")
    args = parser.parse_args()
    output = args.out.resolve()
    output.mkdir(parents=True, exist_ok=False)
    evidence = output / "evidence"
    evidence.mkdir()
    artifact = evidence / "app.js"
    artifact.write_text(f'const exposed = "{SAMPLE_VALUE}";\n', encoding="utf-8")
    scan_args = ["local", str(evidence), "--packs", "leak"]

    # Actual CLI scans: the second scan uses a different redaction salt while
    # retaining the same source path and synthetic fingerprint key.
    before = run_cli(scan_args, 2)
    repeated = run_cli(scan_args, 2, salt="11")
    require(before.coverage_status == repeated.coverage_status == "complete",
            "The selected synthetic file scope did not complete.")
    require(len(before.findings) == len(repeated.findings) == 1,
            "Expected one credential-shaped finding in the synthetic artifact.")
    first, second = before.findings[0], repeated.findings[0]
    require(first.fingerprint and first.fingerprint == second.fingerprint,
            "Stable identity changed for the same key and source.")
    require(first.id != second.id, "Occurrence IDs did not change with redaction salt.")
    save_report(output, "before", before)
    save_report(output, "repeat", repeated)

    artifact.write_text('const message = "synthetic credential removed";\n', encoding="utf-8")
    after = run_cli(scan_args, 0)
    require(not after.findings and after.coverage_status == "complete",
            "The selected file was not clear after removing the synthetic value.")
    save_report(output, "after", after)

    # Explicitly constructed contract fixtures, not scanner observations.
    incomplete = ScanReport("synthetic-export", "local", [], extra={
        "coverage": build_coverage("files", 3, 2, skipped=1,
                                   reasons=["Synthetic export omitted one selected file."]),
    })
    save_report(output, "incomplete-empty", incomplete)
    require(incomplete.verdict["status"] == "REVIEW", "Incomplete scope must require review.")
    public = ScanReport("synthetic-public-config", "local", [Finding(
        type="synthetic_public_config", detector_id="fixture.public_config",
        severity="low", confidence=0.0, source="synthetic-public.js",
        evidence=Evidence(source="synthetic-public.js", redacted_value="[redacted:12345678]"),
        validation_status="public_by_design", category="leak",
        risk_reason="Synthetic public configuration; presence alone is not a vulnerability.",
        remediation="Review access policy separately; do not infer a secret from this fixture.",
    )], extra={"coverage": build_coverage("files", 1, 1)})
    save_report(output, "public-by-design", public)
    unknown = ScanReport.from_dict({"target": "synthetic-legacy", "findings": []})
    save_report(output, "legacy-unknown", unknown)
    require(unknown.coverage_status == "unknown" and unknown.scanner_version is None,
            "Legacy metadata must remain unknown.")

    unchanged = run_cli(["diff", str(output / "before.json"), str(output / "repeat.json")], 0)
    require(not unchanged.findings, "Stable findings were reported as new.")
    partial = run_cli(["diff", str(output / "before.json"), str(output / "incomplete-empty.json")], 2)
    require(not partial.findings and partial.coverage_status == "incomplete",
            "Diff hid incomplete coverage.")
    save_report(output, "incomplete-diff", partial)
    checks = {
        "scanner_version": __version__,
        "synthetic_only": True,
        "actual_cli_scans": ["before", "repeat", "after"],
        "constructed_contract_fixtures": ["incomplete-empty", "public-by-design", "legacy-unknown"],
        "checks_passed": ["redaction", "stable_fingerprint", "report_local_id_changes",
                          "local_remediation", "sarif_roundtrip", "repeat_diff",
                          "incomplete_diff_exit_2", "legacy_metadata_unknown"],
        "upstream_import_tested": False,
        "har_extraction_tested": False,
        "notes": "Paths, timestamps and fingerprints can vary between generated output directories.",
    }
    (output / "checks.json").write_text(json.dumps(checks, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"output": str(output), **checks}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
