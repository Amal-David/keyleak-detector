"""Hand-programmed integer router for the optional v4 role classifier."""

import re
from math import sumprod

# Bound both sides independently. A cue elsewhere on the same line, e.g.
# password_hash next to a release ID, doesn't bind that ID to the password.
_ROLE = (
    r"(?:password|passwd|passphrase|passcode|pwd|secret|token|credential|psk|bearer|"
    r"(?:api|private|access|auth|signing|encryption|master|secret|recovery)[ _-]?key)"
)
_BIND = re.compile(
    _ROLE + r"""(?:["'\x60][\]}]?\s{0,8},|["'\x60\]}]?(?::\s*&?str(?:ing)?)?"""
    r"""(?:\s{0,8}(?:[:=(>→]|is\b|was\b|as\b|to\b)|\s))\s{0,12}(?:[|>][-+]?\s{1,12})?[br@]?["'\x60«“(]?\Z""",
    re.I,
)
_PAIR = re.compile(
    _ROLE + r"""["']?\s{1,16}["']?value["']?\s*[:=]\s*["']?\Z|"""
    r"""\b(?:basic[_-]?auth|setBasicAuth|signIn|login|auth)\s*(?:=\s*)?\(?\s*["'][^"'\r\n]{1,48}["']\s*,\s*["']\Z""",
    re.I,
)
_AFTER = re.compile(
    r"""^["'\x60”»]?\s+(?:as|for|under|into|in|is)\s+(?:(?:the|your|my|new|temporary|client|access|api|auth|database|login)\s+){0,4}"""
    + _ROLE + r"\b(?![ -]+(?:token|key|id|hash|fingerprint|name|digest|label|checksum|alias|thumbprint|identifier)\b)", re.I,
)
_META = re.compile(
    r"""(?:(?-i:[a-z](?:Id|ID))|\bid|_id|hash|digest|fingerprint|checksum|thumbprint|issuer|audience|realm|"""
    r"""username|identifier|alias|reference|public[_ -]?key|label|version|key[_ -]?id|trace[_ -]?id)"""
    r"""["'\x60]?\s{0,8}(?:[:=,]\s{0,8})?["'\x60]?\Z""", re.I,
)
_DESCRIPTION = re.compile(
    r"\b(?:hash|digest|fingerprint|checksum|identifier|name|alias|reference|version|issuer|audience)\s+of\b[^,;:\n]{0,48}\Z"
    r"|\b(?:kubectl|oc)\s+(?:get|describe|delete)\s+secret\s+\Z", re.I,
)
_LOOKUP = re.compile(r"""\b(?:lookup|getenv|read|fetch|get)(?:[_-]?(?:secret|password|token))?\s*\(\s*["']\Z""", re.I)
_LABEL = re.compile(r"""^["'\x60]\s*(?:[:=]|\]\s*=|\svalue\s*=)""", re.I)
_AVOID = re.compile(r"""(?:^|[\s_.-])(?:demo|dummy|example|public|sample|test|mock|fake|placeholder|vault)(?:\b|_)""", re.I)
_BAD_VALUE = re.compile(r"""[/@]\w+\.\w+|://|[{}<>]|^\$|^\w+\.(?:env|config)\.""", re.I)
# Columns are direct binding, argument pair, following role, mixed, varied,
# metadata, lookup, label, ambiguous. Only one binding can be active.
# Each positive unit needs a binding and a shape, with no inhibitor.
_UNITS = (
    (1, 1, 1, 1, 0, -4, -4, -4, -4),
    (1, 1, 1, 0, 1, -4, -4, -4, -4),
    (0, 0, 0, 0, 0,  1,  1,  1,  0),
)
_THRESHOLDS = (2, 2, 1)
_OUTPUT = (4, 3, -6)


def score(text: str, start: int, end: int) -> int:
    """Return a signed decision. Zero delegates the candidate to v4."""
    left = text[max(0, start - 80):start]
    right = text[end:end + 64]
    value = text[start:end]
    meta = bool(_META.search(left) or _DESCRIPTION.search(left))
    lookup = bool(_LOOKUP.search(left))
    label = bool(_LABEL.search(right))
    direct = bool(_BIND.search(left))
    pair = not direct and bool(_PAIR.search(left))
    after = not direct and not pair and bool(_AFTER.search(right))
    if not (direct or pair or after or meta or lookup or label):
        return 0
    digits = any(map(str.isdigit, value))
    mixed = digits and len(value) >= 10 and any(map(str.isupper, value)) and any(map(str.islower, value))
    varied = digits and len(value) >= 14 and len(set(value.lower())) >= 8
    ambiguous = bool(_AVOID.search(left) or _BAD_VALUE.search(value) or left.endswith(("<", "$", "{", "/"))
                     or right.startswith(("@", "/", "=", "(")))
    inputs = (direct, pair, after, mixed, varied, meta, lookup, label, ambiguous)
    return sum(output for row, threshold, output in zip(_UNITS, _THRESHOLDS, _OUTPUT, strict=True)
               if sumprod(row, inputs) >= threshold)
