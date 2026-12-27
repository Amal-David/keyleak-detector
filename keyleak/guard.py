"""Bounded, line-oriented secret checks for a local pipe."""

import json
import re
from typing import BinaryIO, TextIO

from .detectors import CONTEXT_CREDENTIAL, PROVIDER_FORMAT, detectors_for_categories
from .local_scanner import scan_text
from .models import ContextModel, SEVERITY_ORDER
from .redaction import new_run_salt


MAX_RECORD_BYTES = 64 * 1024
MAX_FINDINGS_PER_RECORD = 100
_SGR = re.compile(r"(?:\x1b\[|\x9b)[0-9;:]*m")


def guard_stream(stream: BinaryIO, output: TextIO, *, context_model: bool | ContextModel, provider_formats: bool,
                 fail_on: str) -> int:
    detectors = detectors_for_categories(("logs", "text"), ("leak",))
    if provider_formats:
        detectors.append(PROVIDER_FORMAT)
    if context_model:
        detectors.append(CONTEXT_CREDENTIAL)
    hybrid = context_model == ContextModel.HYBRID
    salt = new_run_salt()
    lines = findings = gaps = 0
    blocked = False

    def emit(event, **fields):
        print(json.dumps({"event": event, **fields}), file=output, flush=True)

    # Allow CRLF even at the byte limit. Drain an oversized line without
    # treating its fragments as separate records or retaining the whole line.
    while raw := stream.readline(MAX_RECORD_BYTES + 2):
        lines += 1
        if len(raw.removesuffix(b"\n").removesuffix(b"\r")) > MAX_RECORD_BYTES:
            gaps += 1
            emit("gap", line=lines, reason="record_too_large")
            while raw and not raw.endswith(b"\n"):
                raw = stream.readline(MAX_RECORD_BYTES + 2)
            continue
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            gaps += 1
            emit("gap", line=lines, reason="invalid_utf8")
            text = raw.decode("utf-8", errors="replace")
        coverage = {"attempted": 0, "failed": 0, "reasons": []}
        matches = scan_text(text, "stdin", detectors, run_salt=salt, coverage=coverage,
                            max_findings=MAX_FINDINGS_PER_RECORD + 1, hybrid=hybrid)
        # Removing terminal styles can also erase a token boundary. Keep raw
        # alerts and deduplicate identical findings across both views.
        plain = _SGR.sub("", text) if "\x1b" in text or "\x9b" in text else text
        if plain != text and len(matches) <= MAX_FINDINGS_PER_RECORD:
            seen = {(f.id, f.severity) for f in matches}
            matches.extend(
                f for f in scan_text(plain, "stdin", detectors, run_salt=salt, coverage=coverage,
                                     max_findings=MAX_FINDINGS_PER_RECORD + 1, hybrid=hybrid)
                if (f.id, f.severity) not in seen
            )
        for finding in matches[:MAX_FINDINGS_PER_RECORD]:
            # Only fixed registry metadata belongs in a log sink. Even the
            # assignment name or a path could contain private data.
            emit("finding", line=lines, detector_id=finding.detector_id, severity=finding.severity)
            findings += 1
            if SEVERITY_ORDER[finding.severity] >= SEVERITY_ORDER[fail_on]:
                blocked = True
        if coverage["failed"]:
            gaps += 1
            emit("gap", line=lines, reason="format_check_failed")
        if len(matches) > MAX_FINDINGS_PER_RECORD:
            gaps += 1
            emit("gap", line=lines, reason="finding_limit")

    if not lines:
        gaps += 1
        emit("gap", reason="empty_input")
    emit("summary", lines=lines, findings=findings, gaps=gaps,
         coverage="incomplete" if gaps else "complete", threshold_met=blocked)
    return 2 if blocked or gaps else 0
