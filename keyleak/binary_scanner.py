"""Bounded, read-only secret scanning for recognized binary artifacts."""

from __future__ import annotations

import hashlib
import base64
import binascii
import re
import struct
from collections import deque
from urllib.parse import unquote_to_bytes
from pathlib import Path
from typing import Iterable, Iterator, Optional, Tuple

from .detectors import REQUIRED_LITERALS, Detector
from .local_scanner import scan_text


MAX_BINARY_FILE_BYTES = 32 * 1024 * 1024
MAX_BINARY_FILES = 1000
MAX_BINARY_TOTAL_BYTES = 100 * 1024 * 1024
MAX_BINARY_TOTAL_WORK_BYTES = 500 * 1024 * 1024
MAX_BINARY_FINDINGS = 10_000
MAX_BINARY_RUNS = 100_000
MAX_BINARY_SCAN_WORK_UNITS = 5 * MAX_BINARY_FILE_BYTES
MAX_BINARY_REGEX_WORK_UNITS = 1_000_000_000
MIN_RUN_CHARS = 4
_ASCII = rb"[\x09-\x0d\x20-\x7e]"
_ASCII_RUN = re.compile(_ASCII + rb"{%d,}" % MIN_RUN_CHARS)
# New rules automatically bypass the shortcut unless every alternative has a marker.
_MARKER = re.compile(
    r"""[-_.:=\s"'(]|a(?:kia|sia|iza|ws|aaa)|introspectionquery|xox|pwd|password|eyj|bearer|key|token|secret|tojson|print""",
    re.ASCII,
)
_MARKED_DETECTORS = {
    identity for identity, literals in REQUIRED_LITERALS.items() if all(_MARKER.search(s) for s in literals)
}
MAX_DECODE_DEPTH = 2
MAX_DECODE_WORK_BYTES = 10 * 1024 * 1024
MAX_DECODE_CANDIDATES = 10_000
MAX_ELF_SECTIONS = 4096
_ENCODED_RUNS = (
    ("hex", re.compile(r"(?<![0-9A-Fa-f])[0-9A-Fa-f]{32,}(?![0-9A-Fa-f])")),
    ("base64", re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{16,}={0,2}(?![A-Za-z0-9+/=])")),
    ("percent", re.compile(r"(?:%[0-9A-Fa-f]{2}){4,}")),
)

_BINARY_SUFFIXES = {".dll", ".exe", ".so", ".dylib", ".wasm", ".bin", ".elf", ".macho"}
_MAGIC_PREFIXES = (
    b"dex\n",
    b"\x7fELF",
    b"MZ",
    b"\x00asm",
    b"\xfe\xed\xfa\xce",
    b"\xce\xfa\xed\xfe",
    b"\xfe\xed\xfa\xcf",
    b"\xcf\xfa\xed\xfe",
    b"\xca\xfe\xba\xbe",
    b"\xbe\xba\xfe\xca",
)


class BinaryScanLimitError(ValueError):
    def __init__(self, message: str, findings: Optional[list] = None):
        super().__init__(message)
        self.findings = findings or []


def binary_scan_limits() -> dict:
    """Capture the active extraction and decoding limits for the scan manifest."""
    return {
        "binary_file_bytes": MAX_BINARY_FILE_BYTES, "binary_files": MAX_BINARY_FILES,
        "binary_total_bytes": MAX_BINARY_TOTAL_BYTES, "binary_total_work_bytes": MAX_BINARY_TOTAL_WORK_BYTES,
        "binary_findings": MAX_BINARY_FINDINGS, "printable_runs": MAX_BINARY_RUNS,
        "extraction_work": MAX_BINARY_SCAN_WORK_UNITS, "detector_work": MAX_BINARY_REGEX_WORK_UNITS,
        "decode_depth": MAX_DECODE_DEPTH, "decode_work_bytes": MAX_DECODE_WORK_BYTES,
        "decode_candidates": MAX_DECODE_CANDIDATES, "elf_sections": MAX_ELF_SECTIONS,
    }


def is_binary_candidate(path: Path) -> bool:
    """Return true for known binary suffixes or recognized executable formats."""
    if path.suffix.lower() in _BINARY_SUFFIXES:
        return True
    try:
        with path.open("rb") as source:
            prefix = source.read(4)
    except OSError:
        return False
    return any(prefix.startswith(magic) for magic in _MAGIC_PREFIXES)


def _printable(value: int) -> bool:
    return 9 <= value <= 13 or 0x20 <= value <= 0x7E


def extract_printable_runs(data: bytes) -> Iterator[Tuple[str, int, int]]:
    """Yield ASCII-range strings in ASCII, UTF-16 and UTF-32 at every alignment."""
    if len(data) > MAX_BINARY_FILE_BYTES:
        raise ValueError("binary file exceeds per-file size limit")
    remaining = MAX_BINARY_SCAN_WORK_UNITS
    # Padding can contribute at most three bytes to an edge UTF-32 character.
    start = max(0, len(data) - len(data.lstrip(b"\0")) - 3) if data.startswith(b"\0" * 1024) else 0
    stop = len(data.rstrip(b"\0")) + 3 if data.endswith(b"\0" * 1024) else len(data)
    for width, little in ((1, True), (2, True), (2, False), (4, True), (4, False)):
        pattern = _ASCII_RUN
        if width > 1:
            # Zero padding cannot start another unit of the same encoding.
            # A byte-wise search therefore covers all alignments in one pass.
            pad = b"\0" * (width - 1)
            unit = _ASCII + pad if little else pad + _ASCII
            pattern = re.compile(rb"(?:%s){%d,}+" % (unit, MIN_RUN_CHARS))
        for match in pattern.finditer(data, start, min(stop, remaining)):
            if match.end() == remaining < len(data):
                break
            first = match.start() + (0 if little else width - 1)
            yield data[first:match.end():width].decode("ascii"), match.start(), width
        remaining -= len(data)
        if remaining < 0:
            raise BinaryScanLimitError("binary scanning work limit reached")


def _dex_runs(data: bytes):
    """Read standard DEX string_ids. Only printable ASCII spans map 1:1 to file offsets."""
    if len(data) < 112 or not re.match(rb"dex\n0(?:35|37|38|39|40)\x00", data):
        raise BinaryScanLimitError("Unsupported or truncated DEX header")
    size, header, endian = struct.unpack_from("<III", data, 32)
    count, table = struct.unpack_from("<II", data, 56)
    data_size, start = struct.unpack_from("<II", data, 104)
    if (size != len(data) or header != 112 or endian != 0x12345678
            or start + data_size != size or start < header
            or (count and (table < header or table % 4 or table + count * 4 > start))):
        raise BinaryScanLimitError("Invalid DEX header or string table")
    if count > MAX_BINARY_RUNS:
        raise BinaryScanLimitError("DEX string count limit reached")
    work = 0
    for index in range(count):
        offset, = struct.unpack_from("<I", data, table + 4 * index)
        length = 0
        for shift in range(0, 35, 7):
            if not start <= offset < size:
                raise BinaryScanLimitError("Invalid DEX string offset")
            byte = data[offset]
            offset += 1
            length |= (byte & 127) << shift
            if byte < 128:
                break
        else:
            raise BinaryScanLimitError("Invalid DEX string length")
        # MUTF-8 uses at most three bytes per UTF-16 code unit. Bound repeated
        # references too, since string IDs need not point to disjoint data.
        limit = min(3 * length + 1, MAX_BINARY_FILE_BYTES - work)
        end = data.find(b"\0", offset, offset + limit)
        if end < 0 or end - offset < length:
            raise BinaryScanLimitError("Invalid or over-budget DEX string")
        work += end - offset + 1
        value = data[offset:end]
        evidence = {"encoding": "dex-mutf8", "dex_string_index": index, "transforms": []}
        if value.isascii():
            if len(value) != length:
                raise BinaryScanLimitError("Invalid DEX string length")
            text = value.decode("ascii")
            if text.isprintable():
                if length >= MIN_RUN_CHARS:
                    yield text, offset, 1, evidence
                continue
        else:
            try:
                decoded = value.replace(b"\xc0\x80", b"\0").decode("utf-8", "surrogatepass")
            except UnicodeDecodeError:
                raise BinaryScanLimitError("Invalid DEX string encoding") from None
            if len(decoded) != length or re.search(rb"[\xf0-\xff]", value):
                raise BinaryScanLimitError("Invalid DEX string encoding or length")
        for match in _ASCII_RUN.finditer(value):
            yield match[0].decode("ascii"), offset + match.start(), 1, evidence


def _analysis_runs(data: bytes):
    """Yield bounded recovery branches; defer depth gaps until other runs are scanned."""
    work = 0
    candidates = 0
    depth_limited = False
    for text, offset, width in extract_printable_runs(data):
        encoding = "ascii" if width == 1 else f"utf-{width * 8}{'le' if data[offset] else 'be'}"
        queue = deque([(text, offset, width, {"encoding": encoding, "transforms": []})])
        while queue:
            current, original_offset, current_width, evidence = queue.popleft()
            yield current, original_offset, current_width, evidence
            if len(current) < 12:
                continue
            for transform, pattern in _ENCODED_RUNS:
                for match in pattern.finditer(current):
                    candidates += 1
                    work += len(match[0])
                    if candidates > MAX_DECODE_CANDIDATES or work > MAX_DECODE_WORK_BYTES:
                        raise BinaryScanLimitError("binary decoding work limit reached")
                    try:
                        if transform == "hex":
                            decoded = bytes.fromhex(match[0])
                        elif transform == "base64":
                            decoded = base64.b64decode(match[0], validate=True)
                        else:
                            decoded = unquote_to_bytes(match[0])
                    except (ValueError, binascii.Error):
                        continue
                    if len(decoded) < MIN_RUN_CHARS or not all(_printable(value) for value in decoded):
                        continue
                    if len(evidence["transforms"]) >= MAX_DECODE_DEPTH:
                        depth_limited = True
                        continue
                    outer_offset = original_offset if evidence["transforms"] else offset + match.start() * width
                    outer_length = evidence.get("encoded_length", len(match[0]) * width)
                    step = {"encoding": transform, "input_offset": match.start(), "input_length": len(match[0])}
                    derived = {"encoding": encoding, "encoded_length": outer_length,
                               "transforms": [*evidence["transforms"], step]}
                    queue.append((decoded.decode("ascii"), outer_offset, 1, derived))
    if depth_limited:
        raise BinaryScanLimitError("binary decoding depth limit reached")


def _elf_layout(data: bytes) -> dict:
    """Read bounded ELF32/64 headers and section ranges, without loading code."""
    if not data.startswith(b"\x7fELF"):
        return {"status": "not_applicable"}
    if len(data) < 16 or data[4] not in (1, 2) or data[5] not in (1, 2) or data[6] != 1:
        return {"format": "ELF", "status": "unsupported", "reason": "Unsupported ELF identification"}
    bits = 32 if data[4] == 1 else 64
    endian = "<" if data[5] == 1 else ">"
    header_format = endian + ("HHIIIIIHHHHHH" if bits == 32 else "HHIQQQIHHHHHH")
    section_format = endian + ("IIIIIIIIII" if bits == 32 else "IIQQQQIIQQ")
    try:
        header = struct.unpack_from(header_format, data, 16)
        section_offset, header_size, section_size, section_count = header[5], header[7], header[10], header[11]
        if header[2] != 1 or header_size < 16 + struct.calcsize(header_format) or header_size > len(data):
            raise ValueError
        if section_count > MAX_ELF_SECTIONS or (section_offset and not section_count):
            return {"format": "ELF", "status": "unsupported", "reason": "ELF extended or excessive section count"}
        if section_count and (not section_offset or section_size < struct.calcsize(section_format)
                              or section_offset + section_size * section_count > len(data)):
            raise ValueError
        sections = []
        for index in range(1, section_count):
            section = struct.unpack_from(section_format, data, section_offset + index * section_size)
            kind, flags, address, start, size = section[1:6]
            if kind != 8 and (start > len(data) or size > len(data) - start):
                raise ValueError
            sections.append({"index": index, "type": kind, "flags": flags, "virtual_address": address,
                             "file_offset": start, "size_bytes": size})
        return {"format": "ELF", "status": "parsed", "bits": bits,
                "byte_order": "little" if endian == "<" else "big", "machine": header[1],
                "section_count": section_count, "sections": sections}
    except (struct.error, ValueError):
        return {"format": "ELF", "status": "malformed", "reason": "Malformed ELF header or section range"}


def scan_binary_bytes(
    data: bytes,
    source: str,
    detectors: Iterable[Detector],
    *,
    run_salt: Optional[bytes] = None,
    max_findings: int = MAX_BINARY_FINDINGS,
    artifact_metadata: Optional[dict] = None,
) -> list:
    """Scan printable strings in bytes without loading or executing the artifact."""
    if len(data) > MAX_BINARY_FILE_BYTES:
        raise ValueError("binary file exceeds per-file size limit")
    findings = []
    detectors = list(detectors)
    requires_marker = all(id(d) in _MARKED_DETECTORS for d in detectors)
    runs = 0
    regex_work_units = 0
    findings_by_location = {}
    finding_run_lengths = []
    layout = _elf_layout(data)
    if artifact_metadata is not None:
        artifact_metadata["native_layout"] = {key: value for key, value in layout.items() if key != "sections"}
    try:
        strings = _dex_runs(data) if data.startswith(b"dex\n") else _analysis_runs(data)
        for text, offset, width, extraction in strings:
            runs += 1
            if runs > MAX_BINARY_RUNS:
                raise BinaryScanLimitError("binary printable-run limit reached")
            remaining_findings = max_findings - len(findings)
            if remaining_findings <= 0:
                raise BinaryScanLimitError("binary finding limit reached", findings)
            regex_work_units += len(text) * len(detectors)
            if regex_work_units > MAX_BINARY_REGEX_WORK_UNITS:
                raise BinaryScanLimitError("binary detector work limit reached", findings)
            if requires_marker and not _MARKER.search(text.lower()):
                continue
            run_findings = scan_text(
                    text,
                    source,
                    detectors,
                    run_salt=run_salt,
                    byte_offset_base=offset,
                    byte_offset_width=width,
                    max_findings=remaining_findings,
                    extraction=extraction,
                )
            for finding in run_findings:
                for section in layout.get("sections", []):
                    start = section["file_offset"]
                    if (section["type"] != 8 and start <= finding.evidence.byte_offset
                            and finding.evidence.byte_offset + finding.evidence.byte_length <= start + section["size_bytes"]):
                        finding.evidence.extraction["section_index"] = section["index"]
                        finding.evidence.extraction["section_file_offset"] = start
                        finding.evidence.extraction["section_size_bytes"] = section["size_bytes"]
                        if section["flags"] & 2:
                            finding.evidence.extraction["virtual_address"] = section["virtual_address"] + finding.evidence.byte_offset - start
                        break
                if width == 1:
                    findings.append(finding)
                    finding_run_lengths.append(len(text))
                    continue

                identity = (
                    finding.detector_id,
                    finding.source,
                    finding.evidence.redacted_value,
                    finding.evidence.line,
                )
                byte_offset = finding.evidence.byte_offset
                locations = findings_by_location.setdefault(identity, {})
                overlapping = next(
                    (locations[offset] for offset in range(byte_offset - width + 1, byte_offset + width)
                     if offset in locations),
                    None,
                )
                if overlapping is None:
                    index = len(findings)
                    findings.append(finding)
                    finding_run_lengths.append(len(text))
                    locations[byte_offset] = index
                elif len(text) > finding_run_lengths[overlapping]:
                    previous_offset = findings[overlapping].evidence.byte_offset
                    del locations[previous_offset]
                    locations[byte_offset] = overlapping
                    findings[overlapping] = finding
                    finding_run_lengths[overlapping] = len(text)
            if len(run_findings) >= remaining_findings:
                raise BinaryScanLimitError("binary finding limit reached", findings)
        if layout["status"] in {"malformed", "unsupported"}:
            raise BinaryScanLimitError(layout["reason"], findings)
    except BinaryScanLimitError as exc:
        raise BinaryScanLimitError(str(exc), findings) from exc
    return findings


def scan_binary_file(
    path: Path,
    detectors: Iterable[Detector],
    *,
    source: Optional[str] = None,
    run_salt: Optional[bytes] = None,
    max_findings: int = MAX_BINARY_FINDINGS,
    artifact_metadata: Optional[dict] = None,
    budget: Optional[dict] = None,
) -> list:
    """Read and scan one bounded binary candidate."""
    size = path.stat().st_size
    if size > MAX_BINARY_FILE_BYTES:
        raise ValueError("binary file exceeds per-file size limit")
    read_limit = MAX_BINARY_FILE_BYTES
    if budget is not None:
        if budget["files"] >= MAX_BINARY_FILES or budget["bytes"] >= MAX_BINARY_TOTAL_BYTES or budget["work_bytes"] >= MAX_BINARY_TOTAL_WORK_BYTES:
            raise BinaryScanLimitError("bounded binary scan file or byte limit reached")
        max_findings = min(max_findings, MAX_BINARY_FINDINGS - budget["findings"])
        if max_findings <= 0:
            raise BinaryScanLimitError("bounded binary finding limit reached")
        read_limit = min(read_limit, MAX_BINARY_TOTAL_BYTES - budget["bytes"],
                         (MAX_BINARY_TOTAL_WORK_BYTES - budget["work_bytes"]) // 5)
        if size > read_limit:
            raise BinaryScanLimitError("bounded binary scan file or byte limit reached")
    with path.open("rb") as artifact:
        data = artifact.read(read_limit + 1)
    if budget is not None:
        budget["files"] += 1
        budget["bytes"] += len(data)
        budget["work_bytes"] += len(data) * 5
    if len(data) > MAX_BINARY_FILE_BYTES:
        raise ValueError("binary file exceeds per-file size limit")
    if len(data) > read_limit:
        raise BinaryScanLimitError("bounded binary scan file or byte limit reached")
    if artifact_metadata is not None:
        artifact_metadata.update(size_bytes=len(data), sha256=hashlib.sha256(data).hexdigest())
    try:
        findings = scan_binary_bytes(data, source or str(path), detectors, run_salt=run_salt,
                                     max_findings=max_findings, artifact_metadata=artifact_metadata)
    except BinaryScanLimitError as exc:
        if budget is not None:
            budget["findings"] += len(exc.findings)
        raise
    if budget is not None:
        budget["findings"] += len(findings)
    return findings
