"""Local file/config scanner for secrets and agent-era exposures."""

from __future__ import annotations

import hashlib
import os
import re
import stat
from dataclasses import replace
from functools import lru_cache
from pathlib import Path
from typing import Iterable, List, Optional, Sequence, Tuple

from .baas_validator import _decode_jwt_claims
from .detectors import (
    CONTEXT_CREDENTIAL, PROVIDER_FORMAT, REQUIRED_LITERALS, Detector, categories_for_packs,
    detectors_for_categories, normalize_packs, redact_secrets, require_provider_formats, shannon_entropy,
)
from .detectors_ast import detect_worm_shape, is_worm_shape_target
from .detectors_fuzzy import FingerprintHit, load_corpus, match_fingerprints
from .detectors_splittoken import SplitTokenMatch, collect_fragments, find_split_tokens
from .fingerprints import finding_fingerprint
from .models import ContextModel, Evidence, Finding, build_coverage, confidence_for_severity
from .redaction import new_run_salt, redact_url, redact_value
from .reporting import build_report
from .sourcemaps import (
    reconstruct_originals,
)


# Lazy: cache the loaded fingerprint corpus across scans within one process.
_FINGERPRINT_CORPUS_CACHE: Optional[List] = None


def _get_fingerprint_corpus():
    global _FINGERPRINT_CORPUS_CACHE
    if _FINGERPRINT_CORPUS_CACHE is None:
        try:
            _FINGERPRINT_CORPUS_CACHE = load_corpus()
        except ValueError:
            _FINGERPRINT_CORPUS_CACHE = []
    return _FINGERPRINT_CORPUS_CACHE


DEFAULT_INCLUDES = ("env", "mcp", "ci", "docker", "sourcemaps", "logs")
MAX_FILE_BYTES = 5 * 1024 * 1024
MAX_OPT_IN_FILES = 1000
MAX_OPT_IN_BYTES = 50 * 1024 * 1024
MAX_OPT_IN_DIRECTORIES = 5000
SKIP_DIRS = {
    ".git",
    ".hg",
    ".keyleak",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    "__pycache__",
    "dist",
    "node_modules",
    "venv",
    ".venv",
}
NON_TEXT_SUFFIXES = {
    ".7z", ".a", ".apk", ".avi", ".avif", ".bin", ".bmp", ".bz2", ".class", ".db", ".dex", ".dll", ".dmg",
    ".dylib", ".eot", ".exe", ".gif", ".gz", ".heic", ".icns", ".ico", ".ipa", ".jar", ".jpeg", ".jpg",
    ".mov", ".mp3", ".mp4", ".o", ".ogg", ".otf", ".pdf", ".png", ".pyc", ".so", ".sqlite", ".tar",
    ".tgz", ".tif", ".tiff", ".ttf", ".wasm", ".wav", ".webm", ".webp", ".whl", ".woff", ".woff2",
    ".xz", ".zip", ".zst",
}
SKIP_GENERATED_FILE_SUFFIXES = {
    "extension/lib/detector-info.js",
    "extension/lib/patterns.js",
}


def _is_convex_source(path: Path, root: Path) -> bool:
    try:
        parts = path.relative_to(root).parts
    except ValueError:
        return False
    return ("convex" in parts[:-1] and "_generated" not in parts and "node_modules" not in parts
            and path.suffix.lower() in {".js", ".ts", ".mjs"}
            and not path.name.endswith((".test.ts", ".spec.ts", ".d.ts")))


def scan_path(
    path: str,
    includes: Sequence[str] = DEFAULT_INCLUDES,
    profile: str = "launch-gate",
    packs: Optional[Iterable[str]] = None,
    *,
    run_salt: Optional[bytes] = None,
    scan_node_modules: bool = False,
    scan_dist: bool = False,
    scan_binaries: bool = False,
    context_model: bool | ContextModel = False,
    provider_formats: bool = False,
    binary_source_prefix: Optional[str] = None,
    _binary_budget: Optional[dict] = None,
    _expanded_archives: Sequence[Path] = (),
    _packaged: bool = False,
):
    """Scan selected local files and retain replay options, byte identities, and coverage gaps."""
    requested_target = Path(path).expanduser()
    if requested_target.is_symlink():
        raise ValueError("scan target must not be a symlink")
    target = requested_target.resolve()
    if _packaged:
        scan_dist = scan_node_modules = True
    _expanded_archives = {path.resolve() for path in _expanded_archives}
    findings: List[Finding] = []
    active_packs = normalize_packs(packs, profile=profile)
    if context_model and "leak" not in active_packs:
        raise ValueError("The context model requires the leak pack")
    if provider_formats:
        if "leak" not in active_packs:
            raise ValueError("Provider formats require the leak pack")
        require_provider_formats()
    active_includes = _effective_includes(includes, active_packs)
    if run_salt is None:
        run_salt = new_run_salt()

    coverage_state = {"attempted": 0, "completed": 0, "skipped": 0, "failed": 0, "reasons": []}
    inventory = {"discovered": 0, "selected": 0, "excluded": 0, "unsupported": 0, "containers": 0, "excluded_directories": 0}
    artifacts = []
    from .database_audit import CATALOG_PATH, audit_supabase_catalog, load_catalog
    catalog_path = target / CATALOG_PATH if target.is_dir() else None
    try:
        root_mode = target.stat().st_mode
    except OSError:
        coverage_state["attempted"] = 1
        _record_coverage(coverage_state, "failed", "scan root is missing or not a regular file or directory")
        target_is_file = False
    else:
        target_is_file = stat.S_ISREG(root_mode)
        if not target_is_file and not stat.S_ISDIR(root_mode):
            coverage_state["attempted"] = 1
            _record_coverage(coverage_state, "failed", "scan root is missing or not a regular file or directory")

    scan_root = target.parent if target_is_file else target
    loaded_maps: set[Path] = set()
    code_files: List[Path] = []
    serialization_files = 0
    binary_budget = _binary_budget if _binary_budget is not None else {"files": 0, "bytes": 0, "work_bytes": 0, "findings": 0}
    for file_path, categories in _iter_candidate_files(
        target, active_includes, scan_node_modules=scan_node_modules,
        scan_dist=scan_dist, scan_binaries=scan_binaries,
        coverage=coverage_state, target_is_file=target_is_file,
        inventory=inventory,
        expanded_archives=_expanded_archives,
        packaged=_packaged,
        extracted_release=_packaged and binary_source_prefix is not None,
    ):
        if file_path == catalog_path and not _packaged:
            continue
        coverage_state["attempted"] += 1
        relative = file_path.name if target_is_file else file_path.relative_to(target).as_posix()
        source = f"{binary_source_prefix.rstrip('/!')}!/{relative}" if binary_source_prefix is not None else str(file_path)
        artifact = {"source": source, "status": "not_scanned"}
        artifacts.append(artifact)
        if scan_binaries:
            from .binary_scanner import (
                BinaryScanLimitError,
                is_binary_candidate,
                scan_binary_file,
            )
            if is_binary_candidate(file_path):
                try:
                    binary_findings = scan_binary_file(
                        file_path, detectors_for_categories(categories, active_packs),
                        source=source, run_salt=run_salt,
                        artifact_metadata=artifact, budget=binary_budget,
                    )
                    findings.extend(binary_findings)
                    artifact["status"] = "scanned"
                except BinaryScanLimitError as exc:
                    artifact["status"] = "partial"
                    findings.extend(exc.findings)
                    _record_coverage(coverage_state, "skipped", str(exc))
                    continue
                except ValueError as exc:
                    _record_coverage(coverage_state, "skipped", str(exc))
                    continue
                except OSError:
                    _record_coverage(coverage_state, "failed", "binary file could not be read")
                    continue
                coverage_state["completed"] += 1
                continue
        serialization = "serialization" in categories and "leak" in active_packs
        serialization_files += int(serialization)
        detectors = detectors_for_categories(categories, active_packs)
        if provider_formats:
            detectors.append(PROVIDER_FORMAT)
        if context_model:
            detectors.append(CONTEXT_CREDENTIAL)
        findings.extend(
            scan_file(
                file_path, detectors,
                run_salt=run_salt, coverage=coverage_state, scan_root=scan_root,
                loaded_maps=loaded_maps,
                source=source, artifact_metadata=artifact, serialization=serialization,
                hybrid=context_model == ContextModel.HYBRID,
            )
        )
        if file_path.suffix.lower() in {".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".py"}:
            code_files.append(file_path)

    # Wave 3.4 — cross-file split-token reassembly. Opt-in via env var because
    # the current algorithm is noisy on real-world corpora (any fragment that
    # already starts with a key prefix produces N×M cross-file findings against
    # every other-file fragment). The 313-repo dogfood scan surfaced this at
    # 7M+ findings on cline/cline alone. Slated for redesign in v0.3 with a
    # proper prefix-bridging gate; meanwhile, callers can opt in with
    # ``KEYLEAK_ENABLE_SPLIT_TOKEN=1``.
    if os.environ.get("KEYLEAK_ENABLE_SPLIT_TOKEN") == "1" and len(code_files) >= 2:
        fragments_by_file = collect_fragments(code_files)
        for match in find_split_tokens(fragments_by_file):
            findings.append(_split_token_finding(match))

    # Dependency lifecycle-hook audit (supply-chain). The regex pack skips
    # node_modules, so a malicious dependency's preinstall/postinstall is
    # otherwise invisible. Runs when the leak pack is active and a manifest is
    # present. Read-only.
    if "leak" in active_packs and target.is_dir():
        # audit_node_dependencies walks for node_modules anywhere under target
        # (incl. nested monorepo packages/*/node_modules) and no-ops if none.
        from .lifecycle_audit import audit_node_dependencies
        for item in audit_node_dependencies(str(target)):
            if binary_source_prefix:
                relative = Path(item.source).relative_to(target).as_posix()
                source = f"{binary_source_prefix}!/{relative}"
                item = replace(item, source=source, evidence=replace(item.evidence, source=source), id="")
            findings.append(item)

    database_audits = []
    if catalog_path is not None and (catalog_path.exists() or catalog_path.is_symlink()):
        coverage_state["attempted"] += 1
        try:
            catalog_findings, catalog_status = audit_supabase_catalog(load_catalog(catalog_path), str(catalog_path))
            findings.extend(catalog_findings)
            database_audits.append(catalog_status)
            coverage_state["completed"] += 1
        except (OSError, ValueError):
            database_audits.append({"provider": "supabase", "status": "failed",
                                    "message": "Database metadata could not be read or was incomplete/invalid."})
            _record_coverage(coverage_state, "failed", "database metadata audit failed")
    convex_source_files = sum(1 for path in code_files if _is_convex_source(path, scan_root))
    if convex_source_files:
        database_audits.append({
            "provider": "convex", "status": "source_review", "files": convex_source_files,
            "message": "Local public registrations were inspected. Static analysis cannot prove authorization; review wrappers, helpers, aliases, and ownership checks.",
        })
    elif target.is_dir() and (target / "convex").is_dir():
        database_audits.append({"provider": "convex", "status": "source_required",
                                "message": "A Convex directory exists but no function source was audited."})

    options = {"include": list(active_includes), "launch_profile": profile, "packs": list(active_packs),
               "scan_node_modules": scan_node_modules, "scan_dist": scan_dist, "scan_binaries": scan_binaries}
    if context_model:
        options["context_model"] = ContextModel.HYBRID if context_model == ContextModel.HYBRID else ContextModel.V4
    if provider_formats:
        options["provider_formats"] = "redact-secret==0.1.0b15"
        if context_model:
            options["context_model_scope"] = "passwords, passphrases and short authentication codes"
    # Compute ids and keyed fingerprints against the original location first.
    # Distinct files may have the same display path after redaction.
    safe_source = lru_cache(maxsize=128)(redact_url)
    for artifact in artifacts:
        artifact["source"] = safe_source(artifact["source"])
    for finding in findings:
        finding.source = safe_source(finding.source)
        finding.evidence.source = safe_source(finding.evidence.source)
        if finding.type in {"secret_serialization", "convex_public_function_review"}:
            finding.evidence.snippet = safe_source(finding.evidence.snippet)
            finding.evidence.redacted_value = safe_source(finding.evidence.redacted_value)
    report = build_report(safe_source(str(target)), findings, scan_mode="local", profile=profile, packs=active_packs,
                          scan_options=options, database_audits=database_audits)
    scopes = ["local files"]
    if provider_formats:
        scopes.append("Redact Secret provider formats on text only")
    if context_model:
        scopes.append("local context model on text only")
    if "serialization" in active_includes:
        scopes.append("Python serialization source review (direct same-file uses)")
        if serialization_files == 0:
            coverage_state["attempted"] += 1
            _record_coverage(coverage_state, "skipped", "No eligible Python serialization sources; this check requires the leak pack")
    if scan_node_modules:
        scopes.append("node_modules sources")
    if scan_dist:
        scopes.append("root dist artifacts")
    if scan_binaries:
        scopes.append("binary strings")
        if coverage_state["attempted"] == 0 and not _expanded_archives:
            coverage_state["attempted"] = 1
            _record_coverage(coverage_state, "skipped", "No eligible files in the requested binary scan scope")
    report.extra["coverage"] = build_coverage(
        ", ".join(scopes), **coverage_state,
    )
    report.extra["inventory"] = inventory
    report.extra["scan_manifest"]["artifacts"] = artifacts
    return report


def _split_token_finding(match) -> Finding:
    snippet = (
        f"{redact_url(match.fragment_a.file)}:{match.fragment_a.line} + "
        f"{redact_url(match.fragment_b.file)}:{match.fragment_b.line} = "
        f"{match.prefix}..."
    )
    return Finding(
        type="split_token_reassembly",
        severity="critical",
        confidence=0.75,
        detector_id="leak.split_token_reassembly",
        source=f"{match.fragment_a.file}+{match.fragment_b.file}",
        evidence=Evidence(
            source=match.fragment_a.file,
            snippet=snippet[:600],
            line=match.fragment_a.line,
            redacted_value=f"{match.prefix}...[reassembled]",
        ),
        risk_reason=(
            f"Two source files contain fragments that concatenate to a string starting with "
            f"{match.prefix!r}. The bundle merges them at runtime; the regex pack sees only the "
            "individual fragments."
        ),
        remediation=(
            "Audit the call site. If the concatenation is intentional, restructure to fetch the "
            "secret server-side. If unintentional, the splitting may be an evasion attempt."
        ),
        validation_status="lead",
        category="leak",
    )


def scan_file(
    file_path: Path,
    detectors: Iterable[Detector],
    *,
    run_salt: Optional[bytes] = None,
    coverage: Optional[dict] = None,
    scan_root: Optional[Path] = None,
    loaded_maps: Optional[set[Path]] = None,
    source: Optional[str] = None,
    artifact_metadata: Optional[dict] = None,
    serialization: bool = False,
    hybrid: bool = False,
) -> List[Finding]:
    """Scan bounded text and local source maps using stable logical provenance."""
    try:
        if file_path.stat().st_size > MAX_FILE_BYTES:
            if coverage is not None:
                _record_coverage(coverage, "skipped", "file exceeds per-file size limit")
            return []
        with file_path.open("rb") as input_file:
            data = input_file.read(MAX_FILE_BYTES + 1)
        if len(data) > MAX_FILE_BYTES:
            if coverage is not None:
                _record_coverage(coverage, "skipped", "file exceeds per-file size limit")
            return []
        content = data.decode("utf-8", errors="ignore")
    except OSError:
        if coverage is not None:
            _record_coverage(coverage, "failed", "file could not be read")
        return []

    source = source or str(file_path)
    if artifact_metadata is not None:
        artifact_metadata.update(size_bytes=len(data), sha256=hashlib.sha256(data).hexdigest(), status="scanned")
    detectors_list = list(detectors)
    failures_before = coverage["failed"] if coverage is not None else 0
    findings = scan_text(content, source, detectors_list, run_salt=run_salt, coverage=coverage, hybrid=hybrid)
    if scan_root is not None and _is_convex_source(file_path, scan_root):
        from .convex_audit import audit_convex_source
        findings.extend(audit_convex_source(content, source))
    if serialization:
        from .serialization_audit import SerializationAuditLimitError, audit_python_serialization
        try:
            findings.extend(audit_python_serialization(data, source))
        except (SyntaxError, ValueError, RecursionError) as exc:
            if isinstance(exc, SerializationAuditLimitError):
                findings.extend(exc.findings)
            if artifact_metadata is not None:
                artifact_metadata["status"] = "partial"
            if coverage is not None:
                _record_coverage(coverage, "skipped", "Python serialization review stopped at a syntax or analysis limit")
            return findings
    # Missing source maps are coverage gaps even when the carrier is readable.
    if file_path.suffix.lower() in {".js", ".mjs", ".cjs", ".html", ".htm", ".map"}:
        def record_map_gap(reason: str) -> None:
            if artifact_metadata is not None:
                artifact_metadata["status"] = "partial"
            if coverage is not None:
                coverage["attempted"] += 1
                _record_coverage(coverage, "skipped", reason)

        originals = reconstruct_originals(
            content, bundle_path=file_path, root=scan_root,
            on_incomplete=record_map_gap, loaded_maps=loaded_maps,
        )
        for entry in originals:
            original = redact_secrets(entry.source_path, {"leak.http_basic_auth", "leak.database_url"})
            source_id = f"{source}#{original}"
            findings.extend(scan_text(entry.content, source_id, detectors_list, run_salt=run_salt,
                                      coverage=coverage, hybrid=hybrid))
    # Wave 2.2 — capability-triad worm-shape scan on install scripts and
    # node_modules sources. Independent of the regex pack; pure behavioral.
    if is_worm_shape_target(file_path):
        match = detect_worm_shape(content, source)
        if match is not None:
            findings.append(_worm_shape_finding(match, run_salt=run_salt))
        # Wave 2.3 — fuzzy-hash fingerprint scan on the same targets.
        corpus = _get_fingerprint_corpus()
        if corpus:
            for hit in match_fingerprints(content, corpus):
                findings.append(_fingerprint_finding(source, hit))
    if coverage is not None:
        if artifact_metadata is not None and coverage["failed"] > failures_before:
            artifact_metadata["status"] = "partial"
        coverage["completed"] += 1
    return findings


def _worm_shape_finding(match, *, run_salt: Optional[bytes] = None) -> Finding:
    summary = (
        f"capability triad in {redact_url(match.source)}: "
        f"env_read line {match.env_read_line}, "
        f"net_egress line {match.net_egress_line}, "
        f"persistence_write line {match.persistence_write_line}"
    )
    evidence = Evidence(
        source=match.source,
        snippet=summary[:600],
        line=match.env_read_line,
        redacted_value=summary[:200],
    )
    finding = Finding(
        type="worm_shape_capability_triad",
        severity="critical",
        confidence=0.85,
        detector_id="leak.worm_shape_capability_triad",
        source=match.source,
        evidence=evidence,
        risk_reason=(
            "A single source exhibits all three Mini Shai-Hulud capabilities: a credential-shaped "
            "env-var read, network egress, and a write into a persistence-relevant directory. "
            "This is the worm payload shape regardless of which strings or hostnames are used."
        ),
        remediation=(
            "Remove the package or vendor the code in-tree. Rotate every credential the install "
            "step could have read. Audit egress logs for the install timeframe."
        ),
        validation_status="lead",
        category="leak",
    )
    return finding


def _fingerprint_finding(source: str, hit: FingerprintHit) -> Finding:
    snippet = (
        f"matched worm fingerprint {hit.name!r} via {hit.matched} "
        f"(score={hit.score:.2f}). References: {', '.join(hit.references) or 'n/a'}"
    )
    return Finding(
        type="worm_fingerprint_match",
        severity="critical",
        confidence=hit.score if hit.matched == "fuzzy" else 0.95,
        detector_id=f"leak.worm_fingerprint.{hit.name}",
        source=source,
        evidence=Evidence(
            source=source,
            snippet=snippet[:600],
            redacted_value=snippet[:200],
        ),
        risk_reason=(
            f"This file matches a known worm payload fingerprint ({hit.name}). "
            f"{hit.description}"
        ),
        remediation=(
            "Treat the host as compromised. Rotate every credential reachable from the affected "
            "machine or CI runner: AWS, GCP, Kubernetes, Vault, GitHub, npm, SSH. Audit egress."
        ),
        validation_status="validated" if hit.matched == "exact" else "lead",
        category="leak",
        references=list(hit.references),
    )


def scan_text(
    content: str,
    source: str,
    detectors: Iterable[Detector],
    *,
    run_salt: Optional[bytes] = None,
    request_url: str = "",
    byte_offset_base: Optional[int] = None,
    byte_offset_width: int = 1,
    max_findings: Optional[int] = None,
    extraction: Optional[dict] = None,
    coverage: Optional[dict] = None,
    hybrid: bool = False,
) -> List[Finding]:
    """Apply detector gates and redact matches while mapping decoded evidence to its carrier."""
    findings: List[Finding] = []
    seen = set()
    public_keys: dict = {}
    track_spans = isinstance(detectors, (list, tuple)) and detectors and (
        detectors[-1] is CONTEXT_CREDENTIAL or detectors[-1] is PROVIDER_FORMAT
    )
    rule_spans = []
    provider_formats = False
    safe_request_url = redact_url(request_url) if request_url else ""
    # Unicode case-insensitive regexes can match characters that lower() cannot reproduce.
    folded = content.lower() if content.isascii() else None
    for detector in detectors:
        if max_findings is not None and len(findings) >= max_findings:
            break
        if folded is not None and (literals := REQUIRED_LITERALS.get(id(detector))):
            for literal in literals:
                if literal in folded:
                    break
            else:
                continue
        if detector is PROVIDER_FORMAT:
            provider_formats = True
            engine = require_provider_formats()
            try:
                matches = engine.scan(content)
                if any(not 0 <= hit.start < hit.end <= len(content) for hit in matches):
                    raise ValueError("Invalid provider format span")
            except Exception:
                # A checker exception can quote input. Preserve built-in results and report a gap.
                if coverage is None:
                    raise ValueError("Provider format scan failed") from None
                coverage["attempted"] += 1
                _record_coverage(coverage, "failed", "Provider format scan failed or exceeded its limits")
                continue
            existing = set(rule_spans)
        elif detector is CONTEXT_CREDENTIAL:
            from .context_model import model_matches
            matches = model_matches(content, folded, rule_spans, provider_formats=provider_formats, hybrid=hybrid)
        else:
            matches = detector.compile().finditer(content)
        line = 1
        line_offset = 0
        for match in matches:
            if max_findings is not None and len(findings) >= max_findings:
                break
            if detector is PROVIDER_FORMAT:
                if match.detector in {"generic-token", "bearer-token"} or match.action == "ignore":
                    continue
                token_start, token_end = match.start, match.end
                if (token_start, token_end) in existing:
                    continue
                raw_value = content[token_start:token_end]
            else:
                group = (detector.capture_group or 1) if match.groups() else 0
                token_start, token_end = match.span(group)
                raw_value = match.group(group)
            if _is_placeholder(raw_value, min_length=detector.min_match_length):
                continue
            # L.3 — database_url placeholder-password gate (skip dev defaults).
            if detector.id == "database_url" and _is_placeholder_db_url(raw_value):
                continue
            # L.4 — Local-dev URL guard: skip findings whose hostname is loopback / .local / .test.
            if _is_local_dev_url(raw_value):
                continue
            if detector.id in {"database_url", "http_basic_auth"} and _is_placeholder_url_login(match.group(0)):
                continue
            # Q.1 — Shannon-entropy filter: dictionary-word matches like
            # `sk-indigo-twilight-color-1` (Skeleton UI class names) shouldn't
            # trip credential detectors.
            min_entropy = getattr(detector, "min_entropy", None)
            if min_entropy is not None and shannon_entropy(raw_value) < min_entropy:
                continue
            # Q.8 — bearer/secret tokens that literally start with a "public"
            # prefix are by definition public.
            if detector.id in {"bearer_token", "openai_api_key", "stripe_secret_key"} and _has_public_prefix(raw_value):
                continue
            if detector.id == "firebase_client_config" and not _in_firebase_config(content, match.start(), match.end()):
                continue
            line += content.count("\n", line_offset, token_start)
            line_offset = token_start
            # Q.6 + Q.9 — AIza referrer-restricted keys: Google's Firebase /
            # Maps / Analytics keys are designed to live in client code.
            # Downgrade severity if ANY client-side marker (firebaseConfig,
            # gapi, googleapis Maps, gtag, fbq) appears in the *same file* —
            # not just near the match (markers usually live elsewhere in
            # the file).
            public_cache_key = (detector.id, raw_value)
            if public_cache_key not in public_keys:
                public_keys[public_cache_key] = _public_by_design_key(detector.id, raw_value, content)
            public_key = public_keys[public_cache_key]
            if public_key:
                # The detector's structured card describes a leaked secret, so
                # these findings carry the plain text only.
                effective_severity, validation_status, remediation_v2 = "low", "public_by_design", None
                risk_reason, remediation = public_key
            elif is_supabase_admin_jwt(detector.id, raw_value):
                effective_severity, validation_status, remediation_v2 = "critical", detector.validation_status, None
                risk_reason, remediation = SUPABASE_ADMIN_KEY_TEXT
            else:
                effective_severity, validation_status = detector.severity, detector.validation_status
                risk_reason, remediation = detector.description, detector.remediation
                remediation_v2 = detector.get_remediation().to_dict()
                if detector is PROVIDER_FORMAT:
                    effective_severity = "high" if match.confidence == "high" else "medium"
                    risk_reason = f"Redact Secret matched {match.detector}. {risk_reason}"
                if detector.id == "gemini_api_key" and _looks_like_client_side_aiza(content):
                    effective_severity = "medium"
            redacted_value = redact_value(raw_value, run_salt=run_salt)
            byte_offset = (
                byte_offset_base + token_start * byte_offset_width
                if byte_offset_base is not None
                else None
            )
            decoded = bool(extraction and extraction.get("transforms"))
            extraction_evidence = dict(extraction) if extraction is not None else None
            if decoded:
                byte_offset = byte_offset_base
                extraction_evidence["decoded_offset"] = token_start
            key = (detector.canonical_id, source, redacted_value, line, byte_offset, token_start if decoded else None)
            if key in seen:
                continue
            seen.add(key)
            if track_spans and detector is not CONTEXT_CREDENTIAL:
                rule_spans.append((token_start, token_end))
            # A later auxiliary check can flag the assignment name itself.
            if track_spans or detector is CONTEXT_CREDENTIAL or detector is PROVIDER_FORMAT:
                redacted_snippet = redacted_value
            elif byte_offset_base is None:
                name = _assigned_name(content, token_start)
                redacted_snippet = f"{name} = {redacted_value}" if name else redacted_value
            else:
                redacted_snippet = ""
            evidence = Evidence(
                source=source,
                snippet=redacted_snippet,
                line=line,
                request_url=safe_request_url,
                redacted_value=redacted_value,
                byte_offset=byte_offset,
                byte_length=(extraction["encoded_length"] if decoded else len(raw_value) * byte_offset_width) if byte_offset is not None else None,
                extraction=extraction_evidence,
            )
            findings.append(
                Finding(
                    type=f"provider_format/{match.detector}" if detector is PROVIDER_FORMAT else detector.result_type,
                    severity=effective_severity,
                    confidence=confidence_for_severity(effective_severity, source),
                    detector_id=detector.canonical_id,
                    source=source,
                    evidence=evidence,
                    risk_reason=risk_reason,
                    remediation=remediation,
                    validation_status=validation_status,
                    category=detector.pack,
                    references=list(detector.references),
                    fingerprint=finding_fingerprint(
                        detector_id=detector.canonical_id,
                        source=source,
                        raw_value=raw_value,
                        request_url=safe_request_url,
                        line=line,
                        byte_offset=byte_offset,
                        decoded_offset=token_start if decoded else None,
                    ),
                    remediation_v2=remediation_v2,
                )
            )
    return findings


def _iter_candidate_files(
    target: Path,
    includes: Sequence[str],
    *,
    scan_node_modules: bool = False,
    scan_dist: bool = False,
    coverage: Optional[dict] = None,
    target_is_file: bool = False,
    scan_binaries: bool = False,
    inventory: dict,
    expanded_archives: Sequence[Path] = (),
    packaged: bool = False,
    extracted_release: bool = False,
):
    """Yield policy-selected files, distinguishing unsupported inputs from explicit exclusions."""
    if target_is_file:
        inventory["discovered"] += 1
        categories = _categories_for_file(target, includes, target.parent)
        if categories or (scan_binaries and _binary_candidate(target)):
            inventory["selected"] += 1
            yield target, categories
        elif scan_binaries and coverage is not None:
            coverage["attempted"] += 1
            _record_coverage(coverage, "skipped", "Unsupported file in requested binary scan scope")
            inventory["unsupported"] += 1
        else:
            inventory["excluded"] += 1
        return

    budgets = {
        "node_modules": {"files": 0, "bytes": 0},
        "dist": {"files": 0, "bytes": 0},
    }
    capped = set()
    traversed_dirs = {"node_modules": 0, "dist": 0}
    deferred_maps = []

    def walk_error(_error):
        if coverage is not None:
            coverage["attempted"] += 1
            _record_coverage(coverage, "failed", "directory could not be read")

    for root, dirs, files in os.walk(target, followlinks=False, onerror=walk_error):
        root_path = Path(root)
        parts = root_path.relative_to(target).parts
        in_node_modules = "node_modules" in parts
        in_dist = "dist" in parts if packaged else parts[:1] == ("dist",)
        active_scope = "node_modules" if in_node_modules else "dist" if in_dist else None
        binary_only = (in_node_modules and not scan_node_modules) or (in_dist and not scan_dist)
        if active_scope:
            if active_scope in capped:
                dirs[:] = []
                continue
            traversed_dirs[active_scope] += 1
            if traversed_dirs[active_scope] > MAX_OPT_IN_DIRECTORIES and active_scope not in capped:
                capped.add(active_scope)
                dirs[:] = []
                if coverage is not None:
                    coverage["attempted"] += 1
                    _record_coverage(coverage, "skipped", f"bounded {active_scope} directory limit reached")
                continue
        kept_dirs = []
        for directory in dirs:
            directory_path = root_path / directory
            is_root_dist = not parts and directory == "dist"
            selected_scope = (
                (directory == "node_modules" and (scan_node_modules or scan_binaries))
                or (packaged and directory == "dist")
                or (is_root_dist and (scan_dist or scan_binaries))
                or (in_node_modules and directory == "dist")
            )
            if not extracted_release and directory in SKIP_DIRS and not selected_scope:
                inventory["excluded_directories"] += 1
                continue
            if directory_path.is_symlink():
                if coverage is not None:
                    coverage["attempted"] += 1
                    _record_coverage(coverage, "skipped", "directory symlink was not traversed")
                continue
            kept_dirs.append(directory)
        dirs[:] = sorted(kept_dirs)
        for filename in sorted(files):
            file_path = root_path / filename
            inventory["discovered"] += 1
            if file_path in expanded_archives:
                inventory["containers"] += 1
                continue
            if not packaged and _is_generated_file(file_path) and not file_path.is_symlink():
                inventory["excluded"] += 1
                continue
            before_attempted = coverage["attempted"] if coverage is not None else 0
            candidate = _candidate_for_local_scan(
                file_path, target, includes, active_scope, budgets, capped, coverage,
                scan_binaries=scan_binaries, binary_only=binary_only, packaged=packaged,
            )
            if candidate is not None:
                inventory["selected"] += 1
                # Preserve budget order but let bundles claim their originals first.
                if file_path.suffix.lower() == ".map":
                    deferred_maps.append(candidate)
                else:
                    yield candidate
            elif scan_binaries and not binary_only and coverage is not None and coverage["attempted"] == before_attempted:
                coverage["attempted"] += 1
                _record_coverage(coverage, "skipped", "Unsupported file in requested binary scan scope")
                inventory["unsupported"] += 1
            else:
                inventory["excluded"] += 1
    yield from deferred_maps


def _candidate_for_local_scan(
    file_path: Path,
    target: Path,
    includes: Sequence[str],
    scope: Optional[str],
    budgets: dict,
    capped: set,
    coverage: Optional[dict],
    *,
    scan_binaries: bool,
    binary_only: bool,
    packaged: bool,
) -> Optional[Tuple[Path, List[str]]]:
    suffix = file_path.suffix.lower()
    if file_path.is_symlink():
        if coverage is not None:
            coverage["attempted"] += 1
            _record_coverage(coverage, "skipped", "file symlink was not scanned")
        return None
    if packaged and not file_path.is_file():
        if coverage is not None:
            coverage["attempted"] += 1
            _record_coverage(coverage, "skipped", "package member is not a readable regular file")
        return None
    binary_candidate = scan_binaries and _binary_candidate(file_path)
    script = suffix in {".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx"}
    if scope and not packaged and not binary_candidate:
        if binary_only or not (script or (scope == "dist" and suffix == ".map")):
            return None
    try:
        resolved_file = file_path.resolve(strict=True)
        resolved_file.relative_to(target)
    except (OSError, ValueError):
        if coverage is not None:
            coverage["attempted"] += 1
            _record_coverage(coverage, "skipped", "file symlink escaped scan root or could not be resolved")
        return None
    if scope:
        if scope in capped:
            return None
        budget = budgets[scope]
        try:
            size = resolved_file.stat().st_size
        except OSError:
            size = MAX_FILE_BYTES + 1
        if budget["files"] >= MAX_OPT_IN_FILES or budget["bytes"] + size > MAX_OPT_IN_BYTES:
            capped.add(scope)
            if coverage is not None:
                coverage["attempted"] += 1
                _record_coverage(coverage, "skipped", f"bounded {scope} file or byte limit reached")
            return None
        budget["files"] += 1
        budget["bytes"] += size
    # Dependencies historically run every active detector on scripts and binaries.
    if scope == "node_modules" and (script or binary_candidate):
        return file_path, []
    categories = _categories_for_file(file_path, includes, target)
    if categories:
        return file_path, categories
    if binary_candidate:
        return file_path, []
    return None


def _binary_candidate(path: Path) -> bool:
    from .binary_scanner import is_binary_candidate

    return is_binary_candidate(path)


def _record_coverage(coverage: dict, field: str, reason: str) -> None:
    coverage[field] += 1
    if len(coverage["reasons"]) < 20:
        coverage["reasons"].append(reason)


def _is_generated_file(path: Path) -> bool:
    normalized = str(path).replace(os.sep, "/")
    return any(normalized.endswith(suffix) for suffix in SKIP_GENERATED_FILE_SUFFIXES)


def _matches_include(path: Path, includes: Sequence[str]) -> bool:
    return bool(_categories_for_file(path, includes))


def _categories_for_file(path: Path, includes: Sequence[str], root: Optional[Path] = None) -> List[str]:
    requested = {include.lower() for include in includes}
    name = path.name.lower()
    full = str(path).lower()
    suffix = path.suffix.lower()
    directory_parts = path.relative_to(root).parts[:-1] if root is not None else path.parts[:-1]

    checks = {
        "env": name.startswith(".env") or name.endswith(".env") or name in {"config.json", "secrets.json"},
        "mcp": "mcp" in name or name in {"claude_desktop_config.json", "codex.json"} or ".cursor" in full,
        "ci": ".github/workflows" in full or name in {".gitlab-ci.yml", "circle.yml", "buildkite.yml"},
        "docker": name in {"dockerfile", "compose.yml", "docker-compose.yml"} or name.endswith(".dockerfile"),
        "sourcemaps": name.endswith((".map", ".js", ".html", ".htm")),
        "logs": name.endswith(".log") or name.endswith(".txt"),
        "agent-assets": (
            name in {"skill.md", "agents.md", "claude.md", ".mcp.json", "mcp.json"}
            or (set(path.parts).intersection({"skills", ".agents", ".codex", ".claude", ".cursor"})
                and suffix in {".md", ".mdc", ".json", ".yaml", ".yml", ".toml", ".sh", ".py", ".js", ".ts"})
        ),
        "serialization": (
            suffix == ".py"
            and not name.startswith("test_") and not name.endswith("_test.py")
            and not name.endswith("_pb2.py")
            and not set(directory_parts).intersection({"test", "tests", "fixtures", "examples", ".venv", "venv", "node_modules", "dist", "build"})
        ),
        "code": suffix in {
            ".py", ".js", ".jsx", ".ts", ".tsx", ".java", ".go", ".rb", ".php", ".cs",
            ".rs", ".swift", ".kt", ".sql", ".graphql", ".html", ".htm",
        },
        "tests": (
            "/test" in full
            or "/tests" in full
            or ".spec." in name
            or ".test." in name
            or name.startswith("test_")
            or name.endswith("_test.py")
        ),
        "docs": "/docs/" in full or suffix in {".md", ".rst", ".adoc"},
        "config": suffix in {".json", ".yml", ".yaml", ".toml", ".ini", ".cfg"} or name in {"package.json", "pyproject.toml"},
    }

    categories = [include for include in requested if checks.get(include, False)]
    if "text" in requested and _is_text_file(path, already_selected=bool(categories)):
        categories.append("text")
    if "agent-assets" in categories:
        categories = sorted(set(categories).union(categories_for_packs(("leak",))))
    return categories


def _is_text_file(path: Path, *, already_selected: bool) -> bool:
    """Whether credential rules should read this file, whatever its name.

    A file no other category selects must be regular, within the size limit and
    free of NUL bytes, so a large data file or an unnamed binary stays an
    inventory exclusion instead of making the whole scan incomplete.
    """
    if path.suffix.lower() in NON_TEXT_SUFFIXES:
        return False
    if already_selected:
        return True
    try:
        info = path.stat()
        if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_FILE_BYTES:
            return False
        with path.open("rb") as handle:
            return b"\0" not in handle.read(8192)
    except FileNotFoundError:
        return False
    except OSError:
        return True  # scan_file records the read failure


def _effective_includes(includes: Sequence[str], packs: Tuple[str, ...]) -> Tuple[str, ...]:
    requested = {include.lower() for include in includes}
    requested.update(categories_for_packs(packs))
    return tuple(sorted(requested))


# "PASSWORD: TOKEN" and https://USER:TOKEN@host pair two halves of a login, so a
# quoted name must close its quote and a bare colon needs a space or quote after it.
_ASSIGNED_NAME = re.compile(
    r"(?:(?P<quote>[\"'`])(?P<quoted>[A-Za-z_][\w.-]{0,39})(?P=quote)|(?<![\w.\"'`-])(?P<bare>[A-Za-z_][\w.-]{0,39}))"
    r"\s{0,4}(?:=|:(?=[\s\"'`]))\s{0,4}[\"'`]?$"
)


def _assigned_name(content: str, start: int) -> str:
    """Return the name the value at ``start`` is assigned to.

    Reports quote nothing else from the file: any nearby text can hold a
    credential that no selected detector recognises.
    """
    line = content[content.rfind("\n", 0, start) + 1:start]
    match = _ASSIGNED_NAME.search(line, max(0, len(line) - 60))
    if not match:
        return ""
    # Inside an open string the "name" can be half of a login.
    before = line[:match.start()]
    if "\\" in before or any(before.count(quote) % 2 for quote in "\"'`"):
        return ""
    name = match["quoted"] or match["bare"]
    return name if redact_secrets(name) == name else ""


# L.3 — placeholder passwords that show up in `postgres://postgres:postgres@...`
# style dev defaults. The 313-repo dogfood produced 323 critical database_url
# findings, the vast majority of them in this dev-default shape. Q.3 expanded
# this with project-name dev defaults the live-URL dogfood surfaced.
_PLACEHOLDER_DB_PASSWORDS = {
    "postgres", "postgresql", "root", "password", "pass", "passwd",
    "hunter2", "changeme", "change-me", "dev", "test", "testing",
    "admin", "default", "secret", "example", "placeholder",
    # Q.3 — additional project-name dev defaults seen in the live dogfood.
    "posthog", "prisma", "hatchet", "convex", "supabase", "redis",
    "mysql", "mongodb", "mongo", "rabbitmq", "kafka", "minio",
    "elastic", "elasticsearch", "clickhouse", "temporal", "appuser",
    "app", "user", "service", "ci", "ci-user", "ci_user",
}

# Q.3 — password suffix patterns that are also placeholders.
_PLACEHOLDER_DB_PASSWORD_SUFFIXES = (
    "_password", "_pass", "_pwd", "_secret", "_credential",
    "-password", "-pass", "-pwd", "-secret",
)

# Q.2 — template / format-string markers in the password component.
# These never appear in a real credential; they always indicate
# interpolation-at-runtime. Q.13 extended with capitalized-braced names.
_TEMPLATE_MARKERS = ("${", "$(", "%s", "%d", "{0}", "{1}", "{{", "<value>", "<your_", "<replace", "{value}")
_BRACED_PLACEHOLDER_RE = re.compile(r"\{[A-Z_][A-Z_0-9]*\}")

# L.3 — database_url regex: postgres://user:pass@host:port/db
_DB_URL_RE = re.compile(
    r"^(?P<scheme>postgres(?:ql)?|mysql2?|mongodb(?:\+srv)?|redis)://"
    r"(?P<user>[^:@/\s]+):"
    r"(?P<password>[^@/\s]+)@"
    r"(?P<host>[^:/?\s]+)",
    re.IGNORECASE,
)


def _is_placeholder_db_url(value: object) -> bool:
    text = str(value or "").strip()
    match = _DB_URL_RE.search(text)
    if not match:
        return False
    user = (match.group("user") or "").strip().lower()
    password = (match.group("password") or "").strip()
    password_lower = password.lower()
    # Q.2 — template/format-string interpolation marker → never a real cred.
    if any(marker in password for marker in _TEMPLATE_MARKERS):
        return True
    if any(marker in user for marker in _TEMPLATE_MARKERS):
        return True
    # Q.13 — capitalized braced placeholders like ``{POSTGRES_PASSWORD}``.
    if _BRACED_PLACEHOLDER_RE.search(password) or _BRACED_PLACEHOLDER_RE.search(match.group("user") or ""):
        return True
    # Q.13 — ALL-CAPS user/password like ``USER``, ``PASSWORD``, ``HOST``.
    raw_user = match.group("user") or ""
    raw_pass = match.group("password") or ""
    if raw_user.isupper() and raw_user.replace("_", "").isalpha():
        return True
    if raw_pass.isupper() and raw_pass.replace("_", "").isalpha():
        return True
    # L.3 — known placeholder password literal.
    if password_lower in _PLACEHOLDER_DB_PASSWORDS:
        return True
    # Q.3 — placeholder password suffixes (`*_password`, `*_pass`, etc.).
    if any(password_lower.endswith(s) for s in _PLACEHOLDER_DB_PASSWORD_SUFFIXES):
        return True
    # Q.4 — user == password is a near-universal dev default
    # (`postgres:postgres@db`, `posthog:posthog@db`, `prisma:prisma@db`).
    if user and user == password_lower:
        return True
    return False


# L.4 — Local-dev URL host guard. Any matched value whose host portion is
# loopback / .local / .test / .lan is almost certainly a dev/test artifact.
# Applies to any detector that captures a URL-shaped value.
_LOCAL_DEV_HOST_RE = re.compile(
    r"://"
    r"(?:[^@/\s]+@)?"
    r"(?P<host>"
    r"localhost|"
    r"127\.\d{1,3}\.\d{1,3}\.\d{1,3}|"
    r"::1|"
    r"\[?::1\]?|"
    r"0\.0\.0\.0|"
    r"host\.docker\.internal|"
    r"[A-Za-z0-9-]+\.(?:local|test|localhost|lan|invalid)"
    r")"
    r"(?::\d+)?"
    r"(?:[/?#]|$)",
    re.IGNORECASE,
)


def _is_local_dev_url(value: object) -> bool:
    text = str(value or "")
    if "://" not in text:
        return False
    return bool(_LOCAL_DEV_HOST_RE.search(text))


# A login whose password is interpolated or masked at runtime, or whose host is
# reserved for documentation (RFC 2606) or local use, cannot be a leaked one.
_URL_LOGIN_RE = re.compile(r"://[^:@/\s]*:(?P<password>[^@\s]+)@(?P<host>[A-Za-z0-9.-]+|\[[0-9A-Fa-f:.]+\])")
_INTERPOLATED_VALUE_RE = re.compile(r"\$\{?[A-Za-z_]\w*\}?|\$\(.*|\{.*\}|<.*>|%\w+%|%[sd]|\*+|\[.*\]|\.{3,}")
_DOCUMENTATION_HOST_RE = re.compile(r"(?:^|\.)example(?:\.(?:com|org|net))?$", re.IGNORECASE)


def _is_placeholder_url_login(value: str) -> bool:
    match = _URL_LOGIN_RE.search(value)
    if not match:
        return False
    password = match.group("password")
    return bool(
        _is_local_dev_url(match.group(0))
        or _DOCUMENTATION_HOST_RE.search(match.group("host"))
        or _INTERPOLATED_VALUE_RE.fullmatch(password)
        or any(marker in password for marker in _TEMPLATE_MARKERS)
        or password.lower() in _PLACEHOLDER_DB_PASSWORDS
        or _is_placeholder(password, min_length=0)
    )


# Q.8 — values that announce themselves as public (``public_key_*``, ``pk_*``,
# ``publishable_*``, ``client_id_*``) shouldn't trip critical secret detectors.
_PUBLIC_PREFIXES = ("public_", "public-", "publishable_", "publishable-", "pk_", "client_id_", "client-id-")


def _has_public_prefix(value: object) -> bool:
    text = str(value or "").strip().lower()
    # The basic_auth / bearer / openai regex may capture a "Bearer foo" or
    # "Authorization: Bearer foo" lead-in; strip it before checking.
    for prefix in ("bearer ", "authorization: bearer ", "bearer:"):
        if text.startswith(prefix):
            text = text[len(prefix):].lstrip()
            break
    return any(text.startswith(p) for p in _PUBLIC_PREFIXES)


# Q.6 — Google's AIza-prefixed keys are often referrer-restricted client keys
# (Firebase, Maps, Analytics, Custom Search). Surface a softer "medium"
# severity when the surrounding snippet has any of these markers. We don't
# fully suppress because un-restricted server keys *do* leak this way too.
_CLIENT_SIDE_AIZA_MARKERS = (
    "firebaseConfig",
    "gapi.client",
    "maps.googleapis.com",
    "googleapis.com/maps",
    "google-analytics.com",
    "googletagmanager.com",
    "googletagservices",
    "firebaseapp",
    "youtube.googleapis.com",
    "GoogleAnalyticsObject",
    "gtag(",
    "fbq(",
    "google.accounts.id",
)


def _looks_like_client_side_aiza(snippet: object) -> bool:
    text = str(snippet or "")
    return any(marker.lower() in text.lower() for marker in _CLIENT_SIDE_AIZA_MARKERS)


# Keys a provider intends to ship to browsers. A match is only "public by
# design" when the value itself proves it: a Google key inside a Firebase web
# config object or a Maps JavaScript URL, or a Supabase JWT whose role claim is
# ``anon``. The broad file-level markers above are not proof and only soften
# severity. Mirrored in extension/lib/analyzer.js.
_GOOGLE_KEY = r"AIza[0-9A-Za-z_-]{35}"
_FIREBASE_KEY_ASSIGNMENT = re.compile(rf"apiKey['\"\s:=]+({_GOOGLE_KEY})(?![\w-])", re.IGNORECASE)
# A property name, not a string value that happens to contain the word.
_FIREBASE_CONFIG_PROPERTY = re.compile(r"(?:authDomain|storageBucket|messagingSenderId)['\"]?\s*:", re.IGNORECASE)
_NEXT_BRACE = re.compile(r"[{}]")
# The host must start the URL and ``key`` must be a whole query parameter,
# not part of the fragment.
_MAPS_JS_KEY = re.compile(
    rf"(?<![\w.:/-])(?:https?:)?//maps\.googleapis\.com/maps/api/js\?(?:[^\s'\"<>#]*[&;])?key=({_GOOGLE_KEY})(?![\w-])",
    re.IGNORECASE,
)
_CONFIG_OBJECT_SPAN = 600
_GOOGLE_BROWSER_KEY_TEXT = (
    "Google browser API key (Firebase web config or Maps JavaScript). Public by design: "
    "it is protected by the key's referrer and API restrictions, not by secrecy.",
    "Confirm in Google Cloud Console that the key is restricted by HTTP referrer and to the APIs it needs.",
)
_SUPABASE_ANON_KEY_TEXT = (
    "Supabase anon key. Public by design: row-level security protects the data, not the key.",
    "Confirm RLS is enabled on every table, then run a scan with --baas-validate to test access.",
)
SUPABASE_ADMIN_KEY_TEXT = (
    "Supabase service_role key. It bypasses row-level security and can read and change every table.",
    "Rotate the key in the Supabase dashboard and use it only in server code. Client code needs the anon or publishable key.",
)


def _in_firebase_config(content: str, start: int, end: int) -> bool:
    """True when ``content[start:end]`` sits in an object literal that also has a Firebase config property.

    ``apiKey: AIza...`` alone also fits a Gemini SDK call, and a Firebase config
    may sit right beside one. Only the brace-free text around the key counts: it
    must open with ``{`` and it ends at the next brace of either kind. A nested
    object or a brace inside a string therefore ends the search early, which can
    only leave a key unlabeled.
    """
    low = max(0, start - _CONFIG_OBJECT_SPAN)
    opening = max(content.rfind("{", low, start), content.rfind("}", low, start))
    if opening < 0 or content[opening] != "{":
        return False
    closing = _NEXT_BRACE.search(content, end, end + _CONFIG_OBJECT_SPAN)
    if not closing:
        return False
    return bool(_FIREBASE_CONFIG_PROPERTY.search(content, opening, closing.start()))


def _supabase_role(token: str) -> str:
    claims = _decode_jwt_claims(token)
    return str(claims.get("role") or "") if isinstance(claims, dict) and claims.get("iss") == "supabase" else ""


def is_supabase_admin_jwt(detector_id: str, value: object) -> bool:
    return detector_id in {"jwt_token", "bearer_token"} and _supabase_role(str(value)) == "service_role"


def _public_by_design_key(detector_id: str, raw_value: object, content: str) -> Optional[Tuple[str, str]]:
    """Return (risk_reason, remediation) when the match is a key meant to be public."""
    value = str(raw_value)
    if detector_id == "gemini_api_key":
        if any(match.group(1) == value for match in _MAPS_JS_KEY.finditer(content)):
            return _GOOGLE_BROWSER_KEY_TEXT
        if any(
            match.group(1) == value and _in_firebase_config(content, match.start(), match.end())
            for match in _FIREBASE_KEY_ASSIGNMENT.finditer(content)
        ):
            return _GOOGLE_BROWSER_KEY_TEXT
    if detector_id in {"jwt_token", "bearer_token"} and _supabase_role(value) == "anon":
        return _SUPABASE_ANON_KEY_TEXT
    return None


def _is_placeholder(value: object, min_length: int = 8) -> bool:
    raw = str(value or "")
    text = raw.strip().lower()
    if min_length > 0 and len(text) < min_length:
        return True
    exact = {"example", "placeholder", "changeme", "dummy", "fake", "test"}
    if text in exact:
        return True
    prefixes = (
        "your_",
        "your-",
        "example_",
        "example-",
        "placeholder_",
        "placeholder-",
        "changeme_",
        "changeme-",
        "dummy_",
        "dummy-",
        "fake_",
        "fake-",
        "test_",
        "test-",
        "xxxx",
        "abcd1234",
    )
    if text.startswith(prefixes):
        return True
    tokens = {token for token in re.split(r"[^a-z0-9]+", text) if token}
    if tokens and tokens.issubset(exact):
        return True
    # Q.13 — well-known placeholder words appearing as a substring of the
    # captured value (``AKIAIOSFODNN7EXAMPLE``, ``ABCDPLACEHOLDER123``, etc.).
    for word in ("example", "placeholder", "changeme", "dummy", "fake"):
        if word in text and len(text) - len(word) < 20:
            return True
    # Q.13 — high single-character repetition is a docs / example placeholder.
    # ``AKIAXXXXXXXXXXXXXXXX``, ``AAAAAAAAAAAAAAAAAAAAA``, etc.
    alnum = re.sub(r"[^a-z0-9]", "", text)
    if alnum and len(alnum) >= 8:
        counts: dict = {}
        for ch in alnum:
            counts[ch] = counts.get(ch, 0) + 1
        most_common_share = max(counts.values()) / len(alnum)
        if most_common_share >= 0.5:
            return True
    # Q.13 — ALL-CAPS-LETTER-ONLY placeholders like ``USER``, ``PASSWORD``,
    # ``POSTGRES_PASSWORD``. Real credentials almost always include digits;
    # require letters-and-underscores only to keep AWS-shaped keys (which are
    # uppercase letters + digits) from being false-positive-suppressed.
    if raw and re.fullmatch(r"[A-Z][A-Z_]*", raw) and "_" in raw or raw in {
        "USER", "USERNAME", "PASSWORD", "PASS", "HOST", "PORT", "DATABASE",
        "DBNAME", "DB", "SECRET", "TOKEN", "API_KEY", "APIKEY",
    }:
        return True
    # Q.13 — capitalized braced placeholder like ``{POSTGRES_PASSWORD}``.
    if re.fullmatch(r"\{[A-Z_][A-Z_0-9]*\}", raw):
        return True
    return False
