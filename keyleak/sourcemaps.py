"""Source-map deobfuscation (Wave 2.1).

Reconstructs original sources from a JavaScript source-map (v3) so detectors
run against ``src/components/Auth.tsx:42`` instead of a minified
``a.js:1:42``. The PR-comment screenshot shows the *original* line.

Safety
------
``fetch_sourcemap_for`` enforces a strict sandbox:

- Size cap (default 8 MiB).
- Same-origin: the .map URL must share scheme + host with the bundle URL.
- No follow-redirects: anything HTTP 3xx is treated as failure.
- No chained .map references: we deobfuscate the immediate sources, not their
  own source maps.

Without these guards, a malicious PR could point ``//# sourceMappingURL=...``
at attacker-controlled hosts that return giant payloads or SSRF targets while
KeyLeak's CI runs with ``GITHUB_TOKEN`` write scope.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterable, List, Optional, Tuple
from urllib.parse import unquote, urljoin, urlparse


MAX_SOURCEMAP_BYTES = 8 * 1024 * 1024  # 8 MiB
MAX_EMBEDDED_SOURCES = 10_000
SOURCE_MAPPING_RE = re.compile(
    r"(?://[#@]|/\*[#@])\s*sourceMappingURL=([^\s'\"<>*]+)\s*(?:\*/?\s*|/\s*)?$",
    re.MULTILINE,
)


@dataclass(frozen=True)
class SourceMapEntry:
    """One reconstructed source from a v3 source map."""

    source_path: str  # logical name from the map's "sources" array
    content: str      # original source text


class SourceMapError(RuntimeError):
    """Recoverable failure parsing or fetching a source map."""


def find_sourcemap_url(bundle_text: str) -> Optional[str]:
    """Return the trailing ``sourceMappingURL`` directive, if present."""

    matches = list(SOURCE_MAPPING_RE.finditer(bundle_text))
    if not matches:
        return None
    return matches[-1].group(1).strip()


def parse_sourcemap_payload(
    text: str, on_incomplete: Optional[Callable[[str], None]] = None,
) -> List[SourceMapEntry]:
    """Parse a v3 source map JSON and yield ``SourceMapEntry`` per source.

    Drops sources without ``sourcesContent`` (those would require a second
    fetch which is forbidden by the sandbox).
    """

    try:
        data = json.loads(text)
    except (ValueError, RecursionError) as exc:
        raise SourceMapError("invalid source map JSON") from exc

    if not isinstance(data, dict):
        raise SourceMapError("source map root must be an object")
    if data.get("version") not in (3, "3", None):
        raise SourceMapError("unsupported source map version")

    sources = data.get("sources")
    contents = data.get("sourcesContent")
    if not isinstance(contents, list) or not contents:
        raise SourceMapError("source map has no embedded sources")
    if not isinstance(sources, list):
        sources = []
    incomplete = "sections" in data or len(sources) != len(contents)
    entries: List[SourceMapEntry] = []
    for index, content in enumerate(contents):
        # Millions of tiny entries can fit under the JSON byte limit.
        if index >= MAX_EMBEDDED_SOURCES:
            if on_incomplete is not None:
                on_incomplete("source map exceeds the embedded source limit")
            break
        if not isinstance(content, str):
            incomplete = True
            continue
        source = sources[index] if index < len(sources) else None
        if not isinstance(source, str) or not source:
            incomplete = True
            source = f"source[{index}]"
        if content:
            entries.append(SourceMapEntry(source_path=source, content=content))
    if incomplete and on_incomplete is not None:
        on_incomplete("source map has missing or invalid source names or content, or unsupported sections")
    return entries


def resolve_declared_sourcemap_path(bundle_path: Path, map_url: str, root: Path) -> Optional[Path]:
    """Resolve a local source-map reference without allowing root escape."""
    try:
        parsed = urlparse(map_url)
    except ValueError:
        return None
    if parsed.scheme or parsed.netloc or map_url.startswith("//"):
        return None
    declared_path = Path(unquote(parsed.path))
    candidate = declared_path if declared_path.is_absolute() else bundle_path.parent / declared_path
    try:
        resolved_root = root.resolve()
        resolved = candidate.resolve(strict=False)
        resolved.relative_to(resolved_root)
    except (OSError, RuntimeError, ValueError):
        return None
    return resolved


def load_sourcemap_from_disk(
    bundle_path: Path,
    map_url: Optional[str] = None,
    root: Optional[Path] = None,
    on_incomplete: Optional[Callable[[str], None]] = None,
    loaded_maps: Optional[set[Path]] = None,
) -> List[SourceMapEntry]:
    """Load a declared local map or locate a conventional sibling ``.map``.

    A bundle file ``dist/app.js`` is typically accompanied by
    ``dist/app.js.map``. Declared relative paths are resolved within ``root``;
    remote references are never fetched. Returns an empty list if no map exists.
    """

    map_path = None
    if map_url:
        map_path = resolve_declared_sourcemap_path(bundle_path, map_url, root or bundle_path.parent)
        if map_path is not None and not map_path.is_file():
            map_path = None
    if map_path is None:
        blocked = False
        for sibling in (bundle_path.with_suffix(bundle_path.suffix + ".map"), bundle_path.with_suffix(".map")):
            if sibling.is_symlink():
                blocked = True
            elif sibling.is_file():
                map_path = sibling
                break
        if map_path is None:
            if (map_url or blocked) and on_incomplete is not None:
                on_incomplete("declared source map is missing or no usable sibling map exists")
            return []

    if loaded_maps is not None:
        if map_path in loaded_maps:
            return []
        loaded_maps.add(map_path)
    try:
        size = map_path.stat().st_size
    except OSError as exc:
        raise SourceMapError(f"could not stat {map_path}: {exc}") from exc
    if size > MAX_SOURCEMAP_BYTES:
        raise SourceMapError(f"source map exceeds {MAX_SOURCEMAP_BYTES} bytes: {map_path}")

    try:
        text = map_path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        raise SourceMapError(f"could not read {map_path}: {exc}") from exc
    return parse_sourcemap_payload(text, on_incomplete)


def is_safe_remote_url(map_url: str, bundle_url: str) -> bool:
    """Enforce same-origin + non-redirect rules on a remote ``.map`` URL.

    Returns False if the URL is not safe to fetch. The caller refuses the
    network fetch when this is False.
    """

    if not map_url or not bundle_url:
        return False

    # Inline data URLs are inline-sourceMap; the caller handles them.
    if map_url.startswith("data:"):
        return False

    resolved = urljoin(bundle_url, map_url)
    parsed_bundle = urlparse(bundle_url)
    parsed_map = urlparse(resolved)
    if parsed_bundle.scheme != parsed_map.scheme:
        return False
    if parsed_bundle.netloc != parsed_map.netloc:
        return False
    return True


def extract_inline_sourcemap(
    map_url: str, on_incomplete: Optional[Callable[[str], None]] = None,
) -> Optional[List[SourceMapEntry]]:
    """Decode an inline ``data:application/json;base64,...`` source map.

    Returns None if the URL is not an inline data URL.
    """

    if not map_url.startswith("data:"):
        return None
    import base64

    head, _, body = map_url.partition(",")
    if not body:
        return None
    if "base64" in head:
        try:
            payload = base64.b64decode(body).decode("utf-8", errors="replace")
        except Exception:
            return None
    else:
        payload = body
    return parse_sourcemap_payload(payload, on_incomplete)


def reconstruct_originals(
    bundle_text: str,
    bundle_path: Optional[Path] = None,
    root: Optional[Path] = None,
    on_incomplete: Optional[Callable[[str], None]] = None,
    loaded_maps: Optional[set[Path]] = None,
) -> List[SourceMapEntry]:
    """Best-effort: return original sources reconstructed from ``bundle_text``.

    Tries inline-data URLs first; falls back to a sibling ``.map`` file when
    ``bundle_path`` is provided. Returns ``[]`` if no usable source map is
    found. Does NOT perform any network IO; remote URLs are skipped here. The
    web-scan path (Wave 2.1c) wires in network fetching with the sandbox above.
    """

    if bundle_path is not None and bundle_path.suffix.lower() == ".map":
        if loaded_maps is not None and bundle_path in loaded_maps:
            return []
        try:
            return parse_sourcemap_payload(bundle_text, on_incomplete)
        except SourceMapError:
            if on_incomplete is not None:
                on_incomplete("source map is invalid or missing embedded sources")
            return []
    url = find_sourcemap_url(bundle_text)
    if url:
        try:
            inline = extract_inline_sourcemap(url, on_incomplete)
        except SourceMapError:
            if on_incomplete is not None:
                on_incomplete("declared inline source map is invalid")
            return []
        if inline is not None:
            return inline
        if url.startswith("data:"):
            if on_incomplete is not None:
                on_incomplete("declared inline source map is invalid")
            return []
    if bundle_path is not None:
        try:
            return load_sourcemap_from_disk(
                bundle_path, map_url=url if url and not url.startswith("data:") else None,
                root=root, on_incomplete=on_incomplete, loaded_maps=loaded_maps,
            )
        except SourceMapError:
            if on_incomplete is not None:
                on_incomplete("source map could not be read or has no embedded sources")
            return []
    return []
