"""Finding diff between two KeyLeak reports (Wave 3.3).

In the first hour of an incident, the question that matters is *what is new*
between the last known-good report and the current one. ``keyleak diff``
takes two reports and emits only the findings present in the second but not
the first, sorted by severity.

Inputs accepted:
- KeyLeak JSON reports (the native format).
- SARIF 2.1.0 reports.

    We identify findings by their stable ``fingerprint`` field when available,
falling back to the older ``id`` field for legacy reports.
"""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Set

from .models import Finding, ScanReport, build_coverage
from .reporting import build_report


def load_report(path: Path) -> ScanReport:
    """Load a JSON or SARIF report. Returns a normalized ``ScanReport``."""

    text = path.read_text(encoding="utf-8")
    data = json.loads(text)
    if isinstance(data, dict) and "runs" in data:
        return _sarif_to_report(data, target=str(path))
    return ScanReport.from_dict(data)


def _sarif_to_report(sarif: Dict[str, Any], target: str = "") -> ScanReport:
    """Read KeyLeak finding semantics and scope while retaining legacy SARIF fallbacks."""
    reports = []
    runs = sarif.get("runs") or []
    if not isinstance(runs, list):
        raise ValueError("SARIF runs must be an array")
    if not runs:
        return ScanReport(target=target, scan_mode="diff", findings=[], scanner_version=None)
    for run in runs:
        findings: List[Dict[str, Any]] = []
        rules_by_id: Dict[str, Dict[str, Any]] = {}
        tool = run.get("tool") or {}
        driver = tool.get("driver") or {}
        is_keyleak = driver.get("name") == "KeyLeak Detector"
        metadata = dict(run.get("properties") or {}) if is_keyleak else {}
        for rule in driver.get("rules") or []:
            if rule.get("id"):
                rules_by_id[rule["id"]] = rule
        for result in run.get("results") or []:
            rule_id = result.get("ruleId") or "sarif:unknown"
            locations = result.get("locations") or []
            location = locations[0] if locations else {}
            phys = (location.get("physicalLocation") or {})
            artifact = (phys.get("artifactLocation") or {}).get("uri") or ""
            region = phys.get("region") or {}
            properties = result.get("properties") or {}
            details = properties if is_keyleak else {}
            evidence = dict(details.get("evidence") or {})
            evidence.setdefault("source", artifact)
            evidence.setdefault("line", region.get("startLine"))
            evidence.setdefault("redacted_value", "")
            for sarif_key, evidence_key in (("byteOffset", "byte_offset"), ("byteLength", "byte_length")):
                if sarif_key in region:
                    evidence.setdefault(evidence_key, region[sarif_key])
            if "extraction" in details:
                evidence.setdefault("extraction", details["extraction"])
            findings.append({
                "id": (result.get("partialFingerprints") or {}).get("findingId") or "",
                "fingerprint": (result.get("partialFingerprints") or {}).get("findingFingerprint") or "",
                "type": (rules_by_id.get(rule_id, {}).get("name")) or rule_id,
                "severity": details.get("severity") or _sarif_level_to_severity(result.get("level")),
                "confidence": details.get("confidence", 0.55),
                "detector_id": rule_id,
                "source": details.get("source") or evidence["source"] or artifact,
                "risk_reason": (result.get("message") or {}).get("text") or "",
                "remediation": details.get("remediation", ((rules_by_id.get(rule_id, {}).get("help") or {}).get("text")) or ""),
                "evidence": evidence,
                "validation_status": details.get("validation_status") or "lead",
                "category": properties.get("category") or "",
                "references": details.get("references") or [],
                "remediation_v2": details.get("remediation_v2"),
            })
        metadata.update(
            target=metadata.get("target") or target,
            scan_mode=metadata.get("scan_mode") or "diff",
            findings=findings,
        )
        if "scanner_version" not in metadata:
            metadata["scanner_version"] = driver.get("version") if is_keyleak else None
        report = ScanReport.from_dict(metadata)
        if any(invocation.get("executionSuccessful") is False for invocation in run.get("invocations") or []):
            # Execution failure is independent of file-scope evidence. Retain
            # original counts and reasons instead of replacing them with a run.
            report.extra["sarif_execution_failed"] = True
        reports.append(report)
    if len(reports) == 1:
        return reports[0]
    statuses = [report.coverage_status for report in reports]
    return ScanReport(
        target=target,
        scan_mode="diff",
        findings=[finding for report in reports for finding in report.findings],
        scanner_version=None,
        extra={
            "coverage": build_coverage(
                "sarif-runs", len(reports), statuses.count("complete"),
                skipped=statuses.count("unknown"), failed=statuses.count("incomplete"),
                reasons=[] if all(status == "complete" for status in statuses) else ["One or more SARIF runs have incomplete or unknown coverage."],
            ),
            "sarif_run_metadata": [
                {key: value for key, value in report.to_dict().items() if key not in {"findings", "summary", "verdict"}}
                for report in reports
            ],
        },
    )


def _sarif_level_to_severity(level: Any) -> str:
    text = str(level or "").lower()
    if text == "error":
        return "high"
    if text == "warning":
        return "medium"
    return "low"


def diff_reports(baseline: ScanReport, current: ScanReport) -> ScanReport:
    """Return a ScanReport containing only findings *new* in ``current``."""

    baseline_ids: Set[str] = {
        key
        for finding in baseline.findings
        for key in _identity_keys(finding)
    }
    # Two fingerprints say for certain whether a key is the same. When either
    # side has none, match by detector and file, and report any finding beyond
    # the baseline's count.
    current_ids = {key for finding in current.findings for key in _identity_keys(finding)}
    unmatched = Counter(
        (f.detector_id, f.source, bool(f.fingerprint)) for f in baseline.findings if not _identity_keys(f).intersection(current_ids)
    )
    new_findings = []
    for finding in current.findings:
        if _identity_keys(finding).intersection(baseline_ids):
            continue
        place = (finding.detector_id, finding.source)
        candidates = [(*place, False)] if finding.fingerprint else [(*place, False), (*place, True)]
        match = next((candidate for candidate in candidates if unmatched[candidate] > 0), None)
        if match:
            unmatched[match] -= 1
            continue
        new_findings.append(finding)
    report = build_report(
        current.target or baseline.target,
        new_findings,
        scan_mode="diff",
        profile=current.extra.get("profile") if isinstance(current.extra, dict) else "diff",
        packs=current.extra.get("packs") if isinstance(current.extra, dict) else None,
    )
    for key in ("coverage", "audit_coverage", "inventory", "scan_manifest", "database_audits", "sarif_run_metadata", "sarif_execution_failed"):
        if key in current.extra:
            report.extra[key] = current.extra[key]
    report.scanner_version = current.scanner_version
    report.generated_at = current.generated_at
    report.retest_command = current.retest_command
    return report


def _identity_keys(finding: Finding) -> Set[str]:
    return {key for key in (finding.fingerprint, finding.id) if key}
