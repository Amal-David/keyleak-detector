"""Regenerate the Chrome extension's detector files from keyleak.detectors."""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from keyleak.extension_bundle import extension_info_js, extension_patterns_js  # noqa: E402

for name, render in (("patterns.js", extension_patterns_js), ("detector-info.js", extension_info_js)):
    (ROOT / "extension" / "lib" / name).write_text(render(), encoding="utf-8")
