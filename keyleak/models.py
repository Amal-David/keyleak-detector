"""Stable report models used by the CLI and web UI."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import StrEnum
from itertools import islice
from typing import Any, Dict, Iterable, List, Optional

from . import __version__
from .fingerprints import FINGERPRINT_PREFIX, finding_fingerprint
from .redaction import redact_snippet, redact_url, redact_value, stable_id


SEVERITY_ORDER = {
    "info": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}

VERDICT_SAFE = "SAFE_TO_SHIP"
VERDICT_REVIEW = "REVIEW"
VERDICT_BLOCK = "BLOCK_SHIP"
REPORT_SCHEMA_VERSION = 1


class ContextModel(StrEnum):
    V4 = "keyleak-gbt-v4"
    HYBRID = "keyleak-hybrid-v1"

    @property
    def flag(self) -> str:
        return "--hybrid-model" if self is ContextModel.HYBRID else "--context-model"


def build_coverage(
    scope: str,
    attempted: int,
    completed: int,
    skipped: int = 0,
    failed: int = 0,
    reasons: Iterable[str] = (),
) -> Dict[str, Any]:
    """Build the shared, serializable coverage summary used by scan modes."""
    reason_items = list(islice(reasons, 21))
    clean_reasons = [redact_snippet(reason)[:200] for reason in reason_items[:20] if isinstance(reason, str)]
    complete = (
        all(type(count) is int and count >= 0 for count in (attempted, completed, skipped, failed))
        and completed == attempted
        and skipped == 0
        and failed == 0
        and not reason_items
    )
    return {
        "schema_version": 1,
        "scope": str(scope)[:100],
        "status": "complete" if complete else "incomplete",
        "attempted": attempted,
        "completed": completed,
        "skipped": skipped,
        "failed": failed,
        "message": "All attempted files were scanned." if complete else "Some scan scope was skipped or failed.",
        "reasons": clean_reasons,
    }


# "not_supported" means KeyLeak has no such audit, which no scan can fix.
_SETTLED_DATABASE_AUDITS = {"complete", "not_supported"}


def coverage_is_incomplete(value: Any) -> bool:
    """Fail closed for malformed coverage summaries and incomplete scans."""
    if not isinstance(value, dict):
        return True
    if type(value.get("schema_version")) is not int or value["schema_version"] != 1:
        return True
    if not isinstance(value.get("scope"), str) or not value["scope"].strip() or len(value["scope"]) > 100:
        return True
    if not isinstance(value.get("status"), str) or value["status"] not in {"complete", "incomplete"}:
        return True
    if not isinstance(value.get("message"), str) or len(value["message"]) > 200:
        return True
    counts = ("attempted", "completed", "skipped", "failed")
    if any(type(value.get(key)) is not int or value[key] < 0 for key in counts):
        return True
    if value["completed"] + value["skipped"] + value["failed"] != value["attempted"]:
        return True
    if (
        not isinstance(value.get("reasons"), list)
        or len(value["reasons"]) > 20
        or any(not isinstance(reason, str) or len(reason) > 200 for reason in value["reasons"])
    ):
        return True
    return value["status"] != "complete" or value["skipped"] > 0 or value["failed"] > 0 or value["completed"] != value["attempted"]


# Wave 1.6 — Structured Remediation contract.
#
# Every finding's emitter (Markdown, SARIF, the CLI `explain` subcommand, the
# extension popup) renders the same four-field card so developers see
# *what leaked*, *why it matters*, *what to do*, and *how to verify*.
# Detectors can populate ``Remediation`` explicitly; if absent, an auto-derived
# Remediation is built from the existing ``description`` / ``attack_scenario``
# / ``remediation`` (single-line) fields so all 43 detectors satisfy the
# contract by default.

@dataclass
class Remediation:
    what_leaked: str
    why_it_matters: str
    fix_steps: List[str]
    verify_command: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "what_leaked": self.what_leaked,
            "why_it_matters": self.why_it_matters,
            "fix_steps": list(self.fix_steps),
            "verify_command": self.verify_command,
        }

    @classmethod
    def from_dict(cls, payload: Dict[str, Any]) -> "Remediation":
        return cls(
            what_leaked=str(payload.get("what_leaked") or ""),
            why_it_matters=str(payload.get("why_it_matters") or ""),
            fix_steps=[str(step) for step in (payload.get("fix_steps") or [])],
            verify_command=str(payload.get("verify_command") or ""),
        )


def derive_remediation(
    description: str,
    attack_scenario: Optional[str],
    remediation_text: str,
) -> Remediation:
    """Build a structured Remediation from existing detector fields."""

    fix_steps = [step.strip() for step in (remediation_text or "").split(". ") if step.strip()]
    if not fix_steps and remediation_text:
        fix_steps = [remediation_text.strip()]
    return Remediation(
        what_leaked=description.strip(),
        why_it_matters=(attack_scenario or description).strip(),
        fix_steps=fix_steps,
        verify_command="",
    )


@dataclass
class Evidence:
    source: str
    snippet: str = ""
    line: Optional[int] = None
    request_url: str = ""
    response_status: Optional[int] = None
    redacted_value: str = ""
    # Presence marks a finding produced by an active probe; reports key off it.
    request_method: str = ""
    byte_offset: Optional[int] = None
    byte_length: Optional[int] = None
    extraction: Optional[Dict[str, Any]] = None

    def to_dict(self) -> Dict[str, Any]:
        """Omit unavailable binary locations while retaining extraction provenance when present."""
        payload = {
            "source": self.source,
            "snippet": self.snippet,
            "line": self.line,
            "request_url": self.request_url,
            "response_status": self.response_status,
            "redacted_value": self.redacted_value,
        }
        if self.request_method:
            payload["request_method"] = self.request_method
        if self.byte_offset is not None:
            payload["byte_offset"] = self.byte_offset
        if self.byte_length is not None:
            payload["byte_length"] = self.byte_length
        if self.extraction is not None:
            payload["extraction"] = self.extraction
        return payload

    @classmethod
    def from_dict(cls, payload: Dict[str, Any]) -> "Evidence":
        """Restore legacy evidence or binary spans without requiring optional extraction fields."""
        from .detectors import redact_secrets  # detectors imports this module

        return cls(
            source=str(payload.get("source") or ""),
            # Reports from 0.9.0 and earlier can quote a neighbouring key in full.
            snippet=redact_secrets(str(payload.get("snippet") or "")),
            line=payload.get("line"),
            request_url=str(payload.get("request_url") or ""),
            response_status=payload.get("response_status"),
            redacted_value=str(payload.get("redacted_value") or ""),
            request_method=str(payload.get("request_method") or ""),
            byte_offset=payload.get("byte_offset"),
            byte_length=payload.get("byte_length"),
            extraction=payload.get("extraction"),
        )


@dataclass
class Finding:
    type: str
    severity: str
    confidence: float
    detector_id: str
    source: str
    evidence: Evidence
    risk_reason: str
    remediation: str
    validation_status: str = "lead"
    category: str = ""
    references: List[str] = field(default_factory=list)
    id: str = ""
    fingerprint: str = ""
    # Wave 1.6 — Structured Remediation card. Optional dict (kept dict-shaped
    # for backward compat with from_dict consumers). Populated by ``scan_text``
    # from the detector. Reporters render it if present.
    remediation_v2: Optional[Dict[str, Any]] = None

    def __post_init__(self) -> None:
        """Normalize severity and distinguish occurrences by source, byte span, and decoded offset."""
        self.severity = normalize_severity(self.severity)
        if not self.id:
            identity = (
                self.type,
                self.detector_id,
                self.source,
                self.evidence.redacted_value,
                self.evidence.line,
                self.evidence.request_url,
            )
            if self.evidence.byte_offset is not None:
                identity += ("byte_offset", self.evidence.byte_offset)
            if self.evidence.extraction and self.evidence.extraction.get("transforms"):
                identity += ("decoded_offset", self.evidence.extraction.get("decoded_offset"))
            self.id = stable_id(*identity)

    def to_dict(self) -> Dict[str, Any]:
        payload = {
            "id": self.id,
            "type": self.type,
            "severity": self.severity,
            "confidence": self.confidence,
            "detector_id": self.detector_id,
            "source": self.source,
            "evidence": self.evidence.to_dict(),
            # Back-compat for older UI/API consumers; evidence.redacted_value is canonical.
            "redacted_value": self.evidence.redacted_value,
            "risk_reason": self.risk_reason,
            "remediation": self.remediation,
            "category": self.category,
            "references": self.references,
            "validation_status": self.validation_status,
        }
        if self.fingerprint:
            payload["fingerprint"] = self.fingerprint
        if self.remediation_v2:
            payload["remediation_v2"] = dict(self.remediation_v2)
        return payload

    @classmethod
    def from_dict(cls, payload: Dict[str, Any]) -> "Finding":
        remediation_v2 = payload.get("remediation_v2")
        if remediation_v2 is not None and not isinstance(remediation_v2, Mapping):
            raise ValueError("Finding remediation_v2 must be an object or null")
        evidence_payload = payload.get("evidence") or {}
        evidence = Evidence.from_dict(
            {
                **evidence_payload,
                "source": evidence_payload.get("source") or payload.get("source") or "",
                "redacted_value": evidence_payload.get("redacted_value") or payload.get("redacted_value") or "",
            }
        )
        return cls(
            type=str(payload.get("type") or "unknown"),
            severity=normalize_severity(payload.get("severity")),
            confidence=float(payload.get("confidence") if payload.get("confidence") is not None else 0.55),
            detector_id=str(payload.get("detector_id") or "runtime:unknown"),
            source=str(payload.get("source") or evidence.source or "unknown"),
            evidence=evidence,
            risk_reason=str(payload.get("risk_reason") or ""),
            remediation=str(payload.get("remediation") or ""),
            validation_status=str(payload.get("validation_status") or "lead"),
            category=str(payload.get("category") or payload.get("pack") or ""),
            references=list(payload.get("references") or []),
            id=str(payload.get("id") or ""),
            fingerprint=str(payload.get("fingerprint") or ""),
            remediation_v2=dict(remediation_v2) if remediation_v2 is not None else None,
        )


@dataclass
class ScanReport:
    target: str
    scan_mode: str
    findings: List[Finding]
    generated_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    retest_command: str = ""
    extra: Dict[str, Any] = field(default_factory=dict)
    scanner_version: Optional[str] = field(default_factory=lambda: __version__)

    @property
    def coverage_status(self) -> str:
        """Summarize recorded scope without interpreting missing metadata as complete."""
        if self.extra.get("sarif_execution_failed") is True:
            return "incomplete"
        recorded = False
        if "coverage" in self.extra:
            recorded = True
            if coverage_is_incomplete(self.extra["coverage"]):
                return "incomplete"
        if "audit_coverage" in self.extra:
            recorded = True
            audit = self.extra["audit_coverage"]
            if (
                not isinstance(audit, dict)
                or audit.get("status") != "complete"
                or audit.get("incomplete_phase_ids")
                or audit.get("incomplete_phases")
            ):
                return "incomplete"
        if "database_audits" in self.extra:
            audits = self.extra["database_audits"]
            if not isinstance(audits, list) or any(
                not isinstance(audit, dict) or audit.get("status") not in _SETTLED_DATABASE_AUDITS
                for audit in audits
            ):
                return "incomplete"
        return "complete" if recorded else "unknown"

    @property
    def fingerprint_metadata(self) -> Dict[str, Any]:
        """Describe emitted identities, independent of the importing process's key."""
        return {
            "scheme": FINGERPRINT_PREFIX,
            "key_required": True,
            "finding_id_scope": "report",
            "present": sum(bool(finding.fingerprint) for finding in self.findings),
            "total": len(self.findings),
        }

    @property
    def summary(self) -> Dict[str, int]:
        counts = {
            "total_findings": len(self.findings),
            "critical_severity": 0,
            "high_severity": 0,
            "medium_severity": 0,
            "low_severity": 0,
            "info_severity": 0,
        }
        for finding in self.findings:
            key = f"{finding.severity}_severity"
            counts[key] = counts.get(key, 0) + 1
        return counts

    @property
    def verdict(self) -> Dict[str, str]:
        """Keep static findings distinct from active confirmation and reject incomplete coverage."""
        counts = self.summary
        blocking = counts["critical_severity"] + counts["high_severity"]
        if blocking:
            # Honest reason (audit W10): the gate is severity-based — a leaked
            # secret is high-severity and must block even though it was found by a
            # static match, so we do NOT require active confirmation to block.
            # "Confirmed" means a LIVE probe verified exploitability (an open RLS
            # table, a working IDOR) — i.e. ``validation_status == "confirmed"``.
            # The static detector default ``"validated"`` is NOT active
            # confirmation (it's an exact-match-quality flag), so it must NOT be
            # reported as confirmed (gate B3-MF1).
            confirmed = sum(
                1 for f in self.findings
                if f.severity in ("critical", "high") and f.validation_status == "confirmed"
            )
            static = blocking - confirmed
            parts = [f"{blocking} high/critical exposure(s)"]
            if confirmed and static:
                parts.append(f"{confirmed} confirmed by active probe, {static} static detection(s) to verify")
            elif confirmed:
                parts.append(f"all {confirmed} confirmed by active probe")
            else:
                parts.append("static detections — verify before relying on them")
            return {
                "status": VERDICT_BLOCK,
                "label": "BLOCK SHIP",
                "reason": f"{'; '.join(parts)}. Fix before release.",
            }
        if "coverage" in self.extra and coverage_is_incomplete(self.extra["coverage"]):
            return {
                "status": VERDICT_REVIEW,
                "label": "REVIEW",
                "reason": "Scan coverage is incomplete or malformed; review skipped or failed scope before release.",
            }
        database_audits = self.extra.get("database_audits", [])
        if not isinstance(database_audits, list) or any(
            not isinstance(audit, dict) or audit.get("status") not in _SETTLED_DATABASE_AUDITS for audit in database_audits
        ):
            return {
                "status": VERDICT_REVIEW,
                "label": "REVIEW",
                "reason": "Database permission or authorization auditing needs owner metadata or source review. See database audit coverage.",
            }
        if counts["medium_severity"]:
            return {
                "status": VERDICT_REVIEW,
                "label": "REVIEW",
                "reason": "Potential exposures or hardening issues need human review.",
            }
        audit_coverage = self.extra.get("audit_coverage")
        if isinstance(audit_coverage, dict) and audit_coverage.get("status") != "complete":
            incomplete = audit_coverage.get("incomplete_phase_ids") or []
            if not isinstance(incomplete, list):
                incomplete = []
            phase_text = ", ".join(str(phase) for phase in incomplete) or "one or more phases"
            return {
                "status": VERDICT_REVIEW,
                "label": "REVIEW",
                "reason": f"Audit coverage is incomplete ({phase_text}); do not treat this assessment as clean.",
            }
        if self.coverage_status == "incomplete":
            return {
                "status": VERDICT_REVIEW,
                "label": "REVIEW",
                "reason": "Recorded scan scope is incomplete or malformed; review coverage before relying on this assessment.",
            }
        coverage = self.extra.get("coverage")
        if isinstance(coverage, dict) and coverage.get("attempted") == 0:
            return {
                "status": VERDICT_REVIEW,
                "label": "NOTHING SCANNED",
                "reason": "No files here match this scan. Check the path and the --include categories.",
            }
        return {
            "status": VERDICT_SAFE,
            "label": ("LOW/INFO FINDINGS ONLY" if counts["total_findings"] else "NO FINDINGS IN SELECTED CHECKS") if self.extra.get("scan_manifest") else "SAFE TO SHIP",
            "reason": "No medium, high, or critical findings were detected in this scan.",
        }

    def to_dict(self) -> Dict[str, Any]:
        payload = dict(self.extra)
        payload.update({
            "schema_version": REPORT_SCHEMA_VERSION,
            "scanner_version": self.scanner_version,
            "coverage_status": self.coverage_status,
            "fingerprint_metadata": self.fingerprint_metadata,
            "target": redact_url(self.target),
            "scan_mode": self.scan_mode,
            "generated_at": self.generated_at,
            "verdict": self.verdict,
            "summary": self.summary,
            "retest_command": self.retest_command,
            "findings": [finding.to_dict() for finding in self.findings],
        })
        return payload

    @classmethod
    def from_dict(cls, payload: Dict[str, Any]) -> "ScanReport":
        """Read current and legacy reports; never guess at an unknown schema."""
        if not isinstance(payload, dict):
            raise ValueError("A KeyLeak report must be a JSON object")
        if "schema_version" in payload and (
            type(payload["schema_version"]) is not int
            or payload["schema_version"] != REPORT_SCHEMA_VERSION
        ):
            raise ValueError("Unsupported KeyLeak report schema_version; expected 1 or an unversioned legacy report")
        manifest = payload.get("scan_manifest")
        scanner_version = payload.get(
            "scanner_version", manifest.get("scanner_version") if isinstance(manifest, dict) else None,
        )
        if scanner_version is not None and (not isinstance(scanner_version, str) or not scanner_version.strip()):
            raise ValueError("Report scanner_version must be a nonempty string or null")
        if "sarif_execution_failed" in payload and type(payload["sarif_execution_failed"]) is not bool:
            raise ValueError("Report sarif_execution_failed must be a boolean")
        packs = payload.get("packs")
        if packs is not None and (not isinstance(packs, list) or any(not isinstance(pack, str) for pack in packs)):
            raise ValueError("Report packs must be an array of strings or null")
        known_keys = {
            "schema_version",
            "scanner_version",
            "coverage_status",
            "fingerprint_metadata",
            "target",
            "scan_mode",
            "generated_at",
            "retest_command",
            "findings",
            "verdict",
            "summary",
        }
        return cls(
            target=str(payload.get("target") or ""),
            scan_mode=str(payload.get("scan_mode") or "runtime"),
            findings=[Finding.from_dict(finding) for finding in payload.get("findings") or []],
            generated_at=str(payload.get("generated_at") or datetime.now(timezone.utc).isoformat()),
            retest_command=str(payload.get("retest_command") or ""),
            extra={key: value for key, value in payload.items() if key not in known_keys},
            scanner_version=scanner_version,
        )


def normalize_severity(severity: object) -> str:
    text = str(severity or "info").lower()
    if text not in SEVERITY_ORDER:
        return "info"
    return text


def confidence_for_severity(severity: str, source: str = "") -> float:
    severity = normalize_severity(severity)
    if severity in {"critical", "high"}:
        return 0.9
    if severity == "medium":
        return 0.7
    if source.lower() in {"url", "request header", "response header"}:
        return 0.65
    return 0.55


def finding_from_legacy(raw: Dict[str, Any], detector_prefix: str = "runtime") -> Finding:
    finding_type = str(raw.get("type") or "unknown")
    severity = normalize_severity(raw.get("severity"))
    source = str(raw.get("source") or "unknown")
    category = str(raw.get("category") or raw.get("pack") or "")
    if not category:
        if finding_type == "access_control_issue":
            category = "access-control"
        else:
            category = "leak"
    raw_value = raw.get("value") if raw.get("value") is not None else raw.get("match", "")
    redacted_value = redact_value(raw_value)
    # Page lines can hold credentials no detector recognised, so they stay out.
    snippet = redacted_value if raw.get("context_lines") else raw.get("context") or raw.get("details") or ""
    detector_id = str(raw.get("detector_id") or f"{detector_prefix}:{finding_type}")
    request_url = redact_url(raw.get("url", ""))
    confidence = (
        float(raw.get("confidence"))
        if raw.get("confidence") is not None
        else float(confidence_for_severity(severity, source))
    )

    evidence = Evidence(
        source=source,
        snippet=redact_snippet(snippet, raw_value),
        line=raw.get("line"),
        request_url=request_url,
        response_status=raw.get("status_code"),
        redacted_value=redacted_value,
    )

    return Finding(
        type=finding_type,
        severity=severity,
        confidence=confidence,
        detector_id=detector_id,
        source=source,
        evidence=evidence,
        risk_reason=str(raw.get("context") or raw.get("details") or f"{finding_type} detected in {source}"),
        remediation=str(raw.get("recommendation") or "Review this finding and remove exposed sensitive data."),
        validation_status=str(raw.get("validation_status") or ("lead" if category != "leak" else "validated")),
        category=category,
        references=list(raw.get("references") or []),
        fingerprint=finding_fingerprint(
            detector_id=detector_id,
            source=source,
            raw_value=raw_value,
            request_url=request_url,
            line=raw.get("line"),
        ),
    )
