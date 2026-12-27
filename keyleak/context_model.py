"""Optional CPU classifier. Only numeric features and learned splits leave the trainer."""

import json
import re
from functools import cache
from heapq import merge
from importlib.resources import files

from .detectors import CONTEXT_CREDENTIAL, shannon_entropy


MIN_MARGIN = 1.5
_PASSWORD = re.compile(r"pass(?:word|wd|phrase|code)|pwd|psk|wi.?fi|recovery|phrase", re.I)
_CUE = re.compile(
    r"pass(?:word|phrase|wd|code)?|pwd|secret|token|key|credential|auth|bearer|session|cookie|"
    r"sign(?:ing|ature)|pin\b|otp|code\b|unlock|recovery|psk|wifi|wi-fi|phrase|-[pu]\b",
    re.I,
)
_ASCII_CUE = re.compile(_CUE.pattern, re.ASCII)
_OPAQUE = re.compile(r"[0-9][a-zA-Z]|[!#$%~*+]")
_ENV_REFERENCE = re.compile(r"(?:process|import\.meta)\.env\.[A-Za-z_]\w*")
_ENV_VARIABLE = re.compile(r"(?:\$[A-Z][A-Z0-9]*_[A-Z0-9_]+|%[A-Z][A-Z0-9]*_[A-Z0-9_]+%)")
_ENV_LOOKUP = re.compile(r"""(?:\b(?:getenv|env)\s*\(|\b(?:env|environ|ENV)\s*\[)\s*["']$""")
_METADATA = re.compile(
    r"""(?:(?<![a-zA-Z0-9])(?i:name|label|alias|serial|revision|identifier|index)"""
    r"""|(?<=[a-z0-9])(?:Name|Label|Alias|Serial|Revision|Identifier|Index)"""
    r"""|(?i:(?:job|request|client|trace|build|release|account|user|operation|artifact|credential|policy|change)[_ -]?id)"""
    r"""|(?i:(?:schema|issuer|project|tenant|workspace|resource|deployment|theme)[_-]?id)"""
    r"""|(?i:(?:status|error|project|currency|country)[_-]?code)"""
    r"""|(?i:(?:cache|sort|partition|primary|foreign|i18n|l10n|translation)[_-]?key|(?:css|design)[_-]?token))"""
    r"""["'\x60]?(?:[ \t]*:[ \t]*(?i:string|str))?(?:[ \t]*[:=][ \t]*["'\x60]?|[ \t]+)$"""
)
_QUOTED_START = re.compile(r"""(:=|=>|\|\|=|\?\?=|[:=(,])[ \t]{0,8}(?:@|[rb])?("{3}|'{3}|["'\x60])""")
_LITERAL_FIELD = re.compile(
    r"""(password|passwd|passphrase|pwd|token|secret|psk|(?:api|access|private|signing|secret)[_-]?key)"""
    r"""(?:["'\x60][\]}]?)?(?:[ \t]*:[ \t]*(?:string|str))?[ \t]*$""",
    re.I,
)
_QUOTED_VALUE = re.compile(r"""[^\s"'\\$\x60{}<>]{6,160}(?=["'\x60])""")
_ATTRIBUTE = re.compile(r"""\b(?:key|name)["']?\s*[:=]\s*["']([\w.-]+)["'][,\s]+["']?value["']?\s*$""", re.I)
_VALUE_SETTER = re.compile(r"""\bset(?:Object|Value|String)?\s*$""", re.I)
_FOR_KEY = re.compile(r"""\s*,?\s*forKey\s*:\s*@?["']([\w.-]{1,80})["']""", re.I)
_CONFIG_START = re.compile(r"^[ \t]*(?:export[ \t]+)?([a-zA-Z_][\w.-]{0,79})[ \t]*[:=][ \t]*", re.M)
_CONFIG_VALUE = re.compile(r"[\w!#%*+./?@^~=-]{12,160}(?=[ \t]*(?:[ \t][#;][^\n]*)?\r?$)", re.M)
_SETTER = re.compile(r"""(?:put|set)(?:String|Property|Value|Env)?\s*\(\s*["'][\w.-]*$""", re.I)
_BUILDER = re.compile(r"(?i:set|with)(?:[A-Z_]\w{0,32})?$")
_XML_FIELD = re.compile(r"<([\w.-]{1,80})>")
_XML_VALUE = re.compile(r"""[^\s'"<>\\{}$]{6,160}(?=</)""")
_LABELS = ("contraseña", "senha", "passwort", "mot de passe", "пароль", "密码", "パスワード",
           "şifre", "parola", "wachtwoord", "lösenord", "hasło", "kata sandi", "비밀번호",
           "mật khẩu", "heslo", "salasana", "كلمة المرور", "पासवर्ड")
_ASCII_LABELS = tuple(label for label in _LABELS if label.isascii())
_PASSWORD_LABELS = "(?:" + "|".join(map(re.escape, _LABELS)) + ")"
_PROSE = re.compile(
    _PASSWORD_LABELS + r"(?:[ \t]+\w{1,16}){0,3}[ \t]*(?:[:：=→]|为|は|is\b|es\b|adalah\b|(?=[«“„「『]))[ \t]*",
    re.I,
)
_PROSE_VALUE = re.compile(r"""[^\s'"<>\\{}$«»“”„「」『』]{8,96}""")
_QUOTES = {'«': '»', '“': '”', '„': '“', '「': '」', '『': '』', '"': '"', "'": "'"}
_NEAR_PASSWORD = re.compile(_PASSWORD_LABELS + r"|password|passwd|passphrase|pwd|secret", re.I)
_MIXED_VALUE = re.compile(r"(?<![\w.+/@#%~$!?=-])[A-Za-z0-9!@#$%]{10,64}(?![\w@#$%/+=~-]|\.\w)")
_CODE = re.compile(
    r"(?<![a-z])(?:pin|otp|totp|passcode|password|2fa|mfa)(?![a-z])|"
    r"(?:one[ -]?time|two[ -]?factor|verification|backup|recovery|login|access|unlock|security)"
    r"[ _-]?(?:code|pin|password|token)\b", re.I,
)
_IMMEDIATE = re.compile(r"""(?:pass(?:word|phrase|wd|code)?|pwd|token|key|secret|psk|pin|code|otp|bearer|phrase)["'\x60]?\s*(?:is\b|[:=])?\s*["'\x60]?$""", re.I)
_PUBLIC = re.compile(
    r"public|fingerprint|digest|checksum|hash|sha\d+|example|sample|placeholder|masked|redacted|"
    r"client[_-]?id|request[_-]?id|uuid|version|nonce|trace[_-]?id|publishable|key[_-]?id", re.I,
)
_ASCII_PUBLIC = re.compile(_PUBLIC.pattern, re.ASCII)
_ASCII_CODE = re.compile(_CODE.pattern, re.ASCII)
_ASCII_IMMEDIATE = re.compile(_IMMEDIATE.pattern, re.ASCII)
_SYMBOL = re.compile(r"[^A-Za-z0-9]")
_TRANSITION = re.compile(r"[a-z][A-Z]|[a-zA-Z]\d|\d[a-zA-Z]")
_SIGNAL = re.compile(
    _PASSWORD_LABELS + r"|pass(?:word|phrase|wd|code)|pwd|secret|credential|token|psk|"
    r"bearer|session|(?:private|secret|api|access|signing|recovery|master)[ _-]?key", re.I,
)
_ADJACENT_ROLE = re.compile("(?:" + _SIGNAL.pattern + r")(?=[^\r\n]{0,8}\Z)", re.I)
_REFERENCE = re.compile(
    r"\benv\b|getenv|environ|\$\{|\$\(|\{\{|secrets?\.|vault[:.]|"
    r"\b(?:demo|dummy|fake|example|placeholder|redacted|sample)\b", re.I,
)
_ROLE = re.compile(
    r"pass(?:word|wd|phrase|code)|pwd|(?:api|access|private|signing|encryption|secret|auth)[ _-]?key|"
    r"secret|token|psk|credential|bearer|authorization|session|cookie|login|verification|recovery|"
    r"şifre|parola|\botp\b|\bpin\b", re.I,
)
_DESCRIPTOR = re.compile(
    r"version|digest|sha\d*|hash|nonce|trace|job|artifact|transaction|identifier|alias|label|request|file|url|"
    r"path|example|placeholder|public|sample|demo|revision|checksum|timestamp|build|image|reference|unrelated|"
    r"serial|customer|data-[a-z]|cache|display|ticket|invoice|handle|_id\b", re.I,
)
_BINDING = re.compile(r"""([\w.-]{1,48})["'\x60\]\}]{0,2}[ \t]*(?:[:=]|=>|:=|is\b|,|\()[ \t]*["'\x60]?$""", re.I)
_RUN = re.compile(r"[^A-Za-z0-9]+|[a-z]+|[A-Z]+|[0-9]+")
_ROLE_MARGIN = 4.0
_TOKEN = re.compile(r"(?<![\w!$%#+*~^/-])[\w!@$%#+*~^/.-]{5,159}[\w!@$%#+*~^/-]={0,2}(?![\w!$%#+*~^/-])")
_QUOTED = re.compile(r"""[^"'\x60\r\n“”«»「」‘’<>\\{}]{6,160}(?=["'\x60”»」’])""")
_ROLE_QUOTES = {'"': '"', "'": "'", chr(96): chr(96), '“': '”', '«': '»', '「': '」', '‘': '’'}
_CREDENTIAL = re.compile(_ROLE.pattern + "|" + _PASSWORD_LABELS + r"|auth|(?:master|client|recovery)[ _-]?key", re.I)
_ASCII_CREDENTIAL = re.compile(_CREDENTIAL.pattern, re.ASCII)
_META_WORD = re.compile(
    r"hash|sha\d*|digest|checksum|trace|fingerprint|thumbprint|version|label|alias|uuid|serial|"
    r"identifier|revision|artifact|name|ticket|address|handle|path|format|hint|schema|file|"
    r"policy|expiry|expired|public|(?:^|[\s_-])id\b|reference|\bref\b|length|_ref\b|_type\b", re.I,
)
_INSTRUCTION = re.compile(r"\b(?:enter|paste|using|use|type|share|copy|set|temporary|provide|current|new|expires|change|rotate)\b", re.I)
_LOOKUP = re.compile(r"\b(?:env|environment|environ|getenv|secretmanager|vault|get|read|load|lookup|fetch)\b|[.$]\{|\.env\b|://|\{\{", re.I)
_EXAMPLE = re.compile(r"example|sample|placeholder|dummy|fictional|mock|fake|demo|redacted|(?:\b|_)test(?:\b|_)", re.I)
_SEPARATOR = re.compile(r"[\[\](){},;&|\n]")
_ASSIGN = re.compile(r"""(?:=|:|\bis\b|\bas\b|\bwas\b|\bto\b|→|=>)[ \t]*["'\x60“«]?$""", re.I)


def candidates(text, folded=None):
    """Walk context cues once instead of evaluating every identifier in a bundle."""
    cues = _ASCII_CUE.finditer(folded) if folded is not None else _CUE.finditer(text)
    cue = next(cues, None)
    if cue is None and not _OPAQUE.search(text):
        return
    for match in CONTEXT_CREDENTIAL.compile().finditer(text):
        start, end = match.span()
        while cue and cue.end() < start - 80:
            cue = next(cues, None)
        if not (cue and cue.start() < end + 24) and not _OPAQUE.search(text, start, end):
            continue
        if _ENV_REFERENCE.fullmatch(text, start, end):
            continue
        if match[0][0].isdigit():
            digits = match[0].replace(" ", "").replace("-", "")
            if digits.isdigit() and (len(set(digits)) == 1 or not _CODE.search(text[max(0, start - 36):start])):
                continue
        yield match


def features(text, start, end):
    """Compute the same bounded integer features at training time and in the CLI."""
    value = text[start:end]
    left = text[max(0, start - 80):start]
    right = text[end:end + 24]
    upper = sum(c.isupper() for c in value)
    lower = sum(c.islower() for c in value)
    digits = sum(c.isdigit() for c in value)
    letters = upper + lower
    # Only the case-insensitive patterns can use folded ASCII. Flags such as -p are case-sensitive.
    if left.isascii() and right.isascii():
        before, after = left.lower(), right.lower()
        cue, public, code, immediate = _ASCII_CUE, _ASCII_PUBLIC, _ASCII_CODE, _ASCII_IMMEDIATE
    else:
        before, after = left, right
        cue, public, code, immediate = _CUE, _PUBLIC, _CODE, _IMMEDIATE
    return [
        len(value), len(set(value)), round(100 * shannon_entropy(value)),
        upper, lower, digits, len(value) - letters - digits,
        len(_TRANSITION.findall(value)), len(set(_SYMBOL.findall(value))),
        int(bool(re.fullmatch(r"[a-fA-F0-9-]+", value))),
        int(bool(re.search(r"[!@#$%*+~]", value))),
        value.count("-"), value.count("_"), value.count("."), value.count("/"),
        int(bool(cue.search(before))), int(bool(cue.search(before[-24:]))),
        int(bool(public.search(before[-36:].split("\n")[-1]))), int(bool(cue.search(after))),
        int(bool(re.search(r"""[:=]\s*["'\x60]?$""", left))),
        int(bool(left and left[-1] in "\"'\x60")),
        int(bool(right and right[0] in "\"'\x60")),
        int(bool(left and left[-1] in "$/{.")),
        int(bool(right and right[0] in "=./(")),
        int(bool(code.search(before[-36:]))), int(bool(immediate.search(before[-36:]))),
        int(value.isdigit()), int(value.isalpha()), value.count(" "),
        int(bool(re.search(r"[:=]\s*$", left))),
        int(bool(re.match(r"""\s*["']?\s*[:=]""", right))),
        int(bool(re.search(r"\b(?:password|phrase|passphrase|psk|wifi)\b", left[-40:], re.I))),
        int(bool(re.match(r"\s*(?:is\b|was\b|=|:)", right, re.I))),
        int(right.startswith("@")), int(left.endswith("/")),
        int(bool(re.search(r"(?:^|\s)-[pu]\s*$", left))),
        int(bool(re.search(r"[a-z][A-Z]", value))), int(bool(re.search(r"[0-9][a-zA-Z]", value))),
    ]


def extended_features(text, start, end, vector, *, role=False):
    """Extend the base vector with binding, cue distance and character-run features."""
    value = text[start:end]
    left = text[max(0, start - 96):start]
    right = text[end:end + 48]
    field = _BINDING.search(left)
    name = field[1] if field else ""
    distance = 100
    for cue in _ROLE.finditer(left):
        distance = len(left) - cue.end()
    runs = _RUN.findall(value)
    distinct = len(set(value.lower()))
    result = [
        *vector, int(bool(field)), int(bool(_ROLE.search(name))), int(bool(_DESCRIPTOR.search(name))),
        distance, int(bool(_DESCRIPTOR.search(left[-28:]))),
        int(bool(_ROLE.search(right))), int(bool(_DESCRIPTOR.search(right))),
        int(bool(re.match(r"""["']?\s*[\]\},;]""", right))),
        int(bool(re.match(r"""["']?\s*[\r\n]""", right))), int(bool(re.search(r"/|\$|\\|\{\{", left[-12:]))),
        int(bool(re.search(r"\b(?:env|environ|getenv|secrets|config)\b", left[-24:], re.I))),
        len(runs), max(map(len, runs)), len(runs[0]), len(runs[-1]),
        int(value[0].isalpha()), int(value[-1].isdigit()), int(value[0] in "$@"), int(value[-1] in "!@#$%"),
        sum(c.isdecimal() for c in value[:4]), sum(c.isdecimal() for c in value[-4:]),
        distinct, int(bool(re.search("[A-Z][a-z]", value))),
        int(bool(re.search(r"[\d#]+[!@#$%]|[!@#$%]\d", value))), int(bool(re.search(r"[!@#$%]", value))),
        int(bool(re.fullmatch(r"[a-fA-F\d]+", value))), int(value.isascii() and value.isidentifier()),
    ]
    if role:
        result.extend(_role_features(value, left, right, name, distinct))
    return result


def role_candidates(text, folded=None):
    """Propose whole quoted literals and individual tokens in source order."""
    cues = _ASCII_CREDENTIAL.finditer(folded) if folded is not None else _CREDENTIAL.finditer(text)
    cue = next(cues, None)
    if cue is None:
        return
    for match in _TOKEN.finditer(text):
        start, end = match.span()
        while cue and cue.end() < start - 96:
            cue = next(cues, None)
        if not cue:
            break
        if cue.start() >= end + 48:
            continue
        if start and text[start - 1] in _ROLE_QUOTES:
            quoted = _QUOTED.match(text, start)
            if quoted and quoted.end() > end and text[quoted.end()] == _ROLE_QUOTES[text[start - 1]]:
                yield quoted
        yield match


def _role_features(value, left, right, name, distinct):
    """Measure which credential or metadata label is closest to a value."""
    last = max(_CREDENTIAL.finditer(left), key=re.Match.end, default=None)
    following = _CREDENTIAL.search(right)
    attribute = max(_META_WORD.finditer(left), key=re.Match.end, default=None)
    gap = left[last.end():] if last else left
    prefix = right[:following.start()] if following else right
    return [
        int(bool(last)), len(gap), int(bool(following)), len(prefix),
        int(bool(attribute)), len(left) - attribute.end() if attribute else 100,
        int(bool(attribute and last and attribute.end() > last.end())),
        int(bool(_META_WORD.search(gap))), int(bool(_META_WORD.search(prefix))),
        int(bool(_META_WORD.search(name))), int(bool(_META_WORD.search(value))),
        int(bool(_META_WORD.search(left[-30:]))), int(bool(_META_WORD.search(right[:24]))),
        int(bool(_EXAMPLE.search(left))), int(bool(_EXAMPLE.search(right))), int(bool(_EXAMPLE.search(value))),
        int(bool(_CREDENTIAL.search(value))), int(bool(_CREDENTIAL.search(name))),
        int(bool(_INSTRUCTION.search(left))), int(bool(_INSTRUCTION.search(right))),
        int(bool(_LOOKUP.search(left[-32:]))), int(bool(_LOOKUP.search(value))),
        int(bool(_REFERENCE.search(left))), int(bool(_PUBLIC.search(right))),
        int(bool(_METADATA.search(left))), int(bool(_ASSIGN.search(left))),
        int(bool(_SEPARATOR.search(gap))), int(bool(_SEPARATOR.search(prefix))),
        int("\n" in gap), int("\n" in prefix), int("=" in gap), int(":" in gap),
        int(bool(re.search(r"[\w.-]+[=:.]", gap))), int(bool(re.search(r"[\w.-]+[=:.]", prefix))),
        int(bool(re.match(r"""["']?\s*[:(=]""", right))),
        int(bool(left and right and _ROLE_QUOTES.get(left[-1]) == right[0])),
        int(bool(re.search(r"[\w./@\\]$", left))), int(bool(re.match(r"[\w/@\\]|\.\w", right))),
        int(bool(re.search(r"[./\\#:&?@]", value))), int(value.endswith("=")),
        int(value.startswith(("$", "/", ".", "@"))), int(value.islower()), int(value.isupper()),
        distinct * 100 // len(value),
    ]


@cache
def weights():
    data = json.loads(files("keyleak").joinpath("context_model.json").read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not all(isinstance(data.get(k), list) and data[k] for k in ("base", "context", "role")):
        raise ValueError("Incomplete context model")
    return data["base"], data["context"], data["role"]


def margin(vector, trees):
    result = 0.0
    for node in trees:
        while isinstance(node, list):
            feature, threshold, left, right = node
            node = left if vector[feature] <= threshold else right
        result += node
    return result


def _quoted_assignments(text):
    """Keep punctuation and padding inside a directly assigned literal."""
    ordinary = CONTEXT_CREDENTIAL.compile()
    for opening in _QUOTED_START.finditer(text):
        start = opening.end()
        # Bare "key" and "code" also name cache entries and build metadata.
        field = _LITERAL_FIELD.search(text, max(0, start - 48), opening.start())
        separator = opening[1]
        key = value = None
        if not field:
            if separator in (":", "(") and _VALUE_SETTER.search(text, max(0, start - 24), opening.start()):
                value = _QUOTED_VALUE.match(text, start)
                if value:
                    key = _FOR_KEY.match(text, value.end() + len(opening[2]), value.end() + 96)
            elif separator in (":", "=") and "value" in text[max(0, start - 24):start].lower():
                key = _ATTRIBUTE.search(text, max(0, start - 96), opening.start())
            if not key or _PUBLIC.search(key[1]):
                continue
            field = _LITERAL_FIELD.search(key[1])
        if not field:
            continue
        if separator == "(" and not key and not _BUILDER.search(text, max(0, field.start() - 36), field.start()):
            continue
        if separator == "," and not _SETTER.search(text, max(0, start - 96), field.end(1)):
            continue
        value = value or _QUOTED_VALUE.match(text, start)
        if not value and field[1].lower() == "passphrase":
            value = ordinary.match(text, start)
        if not value or not text.startswith(opening[2], value.end()):
            continue
        if value[0].lower().startswith(("http:", "https:", "data:")):
            continue
        if key or separator not in (":", "=") or any(c in field[0] for c in "]}:") or len(opening[2]) > 1:
            if not _PUBLIC.search(text[max(0, start - 36):start]):
                yield value, field[1]
        else:
            # Keep the normal candidate gate for ordinary quoted assignments.
            token = ordinary.match(text, start)
            if not token or token.end() < value.end():
                yield value, None


def _config_assignments(text):
    if "=" not in text and ":" not in text:
        return
    for opening in _CONFIG_START.finditer(text):
        field = _LITERAL_FIELD.search(opening[1])
        if not field or _PUBLIC.search(opening[0]):
            continue
        value = _CONFIG_VALUE.match(text, opening.end())
        if value and re.search("[a-zA-Z]", value[0]) and re.search("[0-9]", value[0]):
            yield value, field[1]


def _xml_assignments(text):
    if "</" not in text:
        return
    for opening in _XML_FIELD.finditer(text):
        field = _LITERAL_FIELD.search(opening[1])
        if field and not _PUBLIC.search(opening[1]):
            value = _XML_VALUE.match(text, opening.end())
            if value and text.startswith(f"</{opening[1]}>", value.end()):
                yield value, field[1]


def _localized_passwords(text, folded):
    if folded is not None and not any(term in folded for term in _ASCII_LABELS):
        return
    for opening in _PROSE.finditer(text):
        start = opening.end()
        closing = _QUOTES.get(text[start:start + 1])
        value = _PROSE_VALUE.match(text, start + 1 if closing else start)
        if not value:
            continue
        if closing:
            if not text.startswith(closing, value.end()):
                continue
        elif value.end() < len(text) and not text[value.end()].isspace():
            continue
        elif value[0].endswith((".", ",", "。")):
            value = _PROSE_VALUE.match(text, start, value.end() - 1)
        if value and re.search(r"\d", value[0]) and re.search("[a-zA-Z]", value[0]):
            yield value, "password"


def _nearby_passwords(text):
    # Punctuation alone is common in identifiers. Require a nearby password
    # label and a standalone value, excluding email and URL fragments.
    if not any(char in text for char in "!@#$%"):
        return
    for value in _MIXED_VALUE.finditer(text):
        raw = value[0]
        if not all(re.search(pattern, raw) for pattern in ("[!@#$%]", "[0-9]", "[A-Z]", "[a-z]")):
            continue
        left = text[max(0, value.start() - 48):value.start()]
        if _NEAR_PASSWORD.search(left) and not _PUBLIC.search(left):
            yield value, "password"


def _reconsider(text, start, end, vector, trees):
    # Only spend the second pass on a plausible literal with a credential
    # cue on the same line. Do not share decisions across different contexts.
    length, _, entropy, upper, _, digits = vector[:6]
    if not (upper or digits) or not 8 <= length <= 96 or entropy < 280 or vector[17]:
        return False
    left = text[max(0, start - 96):start]
    right = text[end:end + 40]
    # A token fragment is not evidence for a complete credential. Keep the
    # original model's decisions for paths, email and dotted or padded values.
    if left.endswith(("/", ".", "@")) or right.startswith(("/", "@", "=")) or re.match(r"\.[\w.]", right):
        return False
    if _METADATA.search(left[-48:]):
        return False
    # An ID or reset link near a password prompt is usually metadata.
    cue = _ADJACENT_ROLE.search(left)
    if cue and re.search(r"(?i)\bid\b|_id\b|reset|link|file|path", left[cue.end():]):
        return False
    if not cue:
        following = _SIGNAL.search(right.split("\n", 1)[0])
        # A field name in the next argument is not a label for this one.
        if not following or following.start() > 8 or re.search(r"[,;|}\]]", right[:following.start()]):
            return False
    if _REFERENCE.search(left) or _SIGNAL.search(text, start, end):
        return False
    mixed = all(vector[3:6]) and not _DESCRIPTOR.search(left[-32:])
    return margin(extended_features(text, start, end, vector), trees) >= (MIN_MARGIN if mixed else 3.5)


def _initial_matches(text, folded, rule_spans, trees, context, provider_formats):
    decisions = {}
    emitted_end = 0
    ordinary = ((match, None) for match in candidates(text, folded))
    ordered = merge(_quoted_assignments(text), _config_assignments(text), _xml_assignments(text),
                    _localized_passwords(text, folded), _nearby_passwords(text), ordinary,
                    key=lambda pair: pair[0].start())
    for match, field in ordered:
        start, end = match.span()
        if start < emitted_end:
            continue
        if provider_formats:
            # A failed format check is weak evidence for a generic token. Limit
            # the classifier to passwords, phrases and short authentication codes.
            left = text[max(0, start - 48):start]
            if not (field == "password" or _PASSWORD.search(left) or (end - start <= 12 and _CODE.search(left))):
                continue
        while rule_spans and rule_spans[-1][1] <= start:
            rule_spans.pop()
        if rule_spans and rule_spans[-1][0] < end:
            continue
        # Repeated log templates share features. Never cache source text or values.
        if field:
            if _ENV_REFERENCE.fullmatch(match[0]) or match[0].lower().startswith(("http:", "https:", "data:", "//")):
                continue
            # Use the same assignment syntax as the paired training examples.
            prefix = f'"{field}": "'
            normalized = prefix + match[0] + '"'
            vector = tuple(features(normalized, len(prefix), len(normalized) - 1))
        else:
            vector = tuple(features(text, start, end))
        if vector not in decisions:
            if len(decisions) >= 1024:
                decisions.clear()
            # A long mixed-case value with digits bound directly to a credential
            # cue has stronger context than a free-standing candidate.
            length, _, entropy, upper, lower, digits = vector[:6]
            direct = vector[25] and not vector[17]  # _IMMEDIATE without a nearby _PUBLIC marker
            strong = direct and length >= 16 and upper and lower and digits and entropy >= 300
            decisions[vector] = margin(vector, trees) >= (0.5 if provider_formats or strong else MIN_MARGIN)
        if decisions[vector] or (not field and _reconsider(text, start, end, vector, context)):
            left = text[max(0, start - 48):start]
            if _ENV_VARIABLE.fullmatch(text, start, end) or (decisions[vector] and _METADATA.search(left)):
                continue
            if match[0].isidentifier():
                if _ENV_LOOKUP.search(left) and text[end:end + 1] == left[-1]:
                    continue
                if left.endswith("%(") and text.startswith((")s", ")r"), end):
                    continue
            emitted_end = end
            yield match


def _eligible_literal(text, match, provider_formats):
    start, end = match.span()
    value = match[0]
    if value.isdigit() or (value.isalpha() and value.islower()):
        return False
    if value.startswith(("/", ".", "$")) or _SIGNAL.search(value) or _ENV_VARIABLE.fullmatch(value):
        return False
    left = text[max(0, start - 48):start]
    if provider_formats and not (_PASSWORD.search(left) or (end - start <= 12 and _CODE.search(left))):
        return False
    if _METADATA.search(left) or _ENV_LOOKUP.search(left) or _ENV_REFERENCE.fullmatch(value):
        return False
    if left.endswith(("$", "/", "{", "@")) or text[end:end + 1] in ("@", "/"):
        return False
    return not (_META_WORD.search(left[-22:]) or _EXAMPLE.search(left))


def model_matches(text, folded, rule_spans, *, provider_formats=False, hybrid=False):
    """Keep provider spans authoritative and emit nonoverlapping model leads in order."""
    base, context, role = weights()
    if hybrid:
        from .hybrid_model import score
    rule_spans.sort(reverse=True)
    initial = _initial_matches(text, folded, rule_spans.copy(), base, context, provider_formats)
    prior = next(initial, None)
    end = 0
    scores = {}
    for match in role_candidates(text, folded):
        start, stop = match.span()
        while prior and prior.end() <= start:
            end = prior.end()
            yield prior
            prior = next(initial, None)
        if start < end:
            continue
        reviewing = prior is not None and prior.span() == match.span()
        if not reviewing:
            if prior and prior.start() < stop:
                continue
            while rule_spans and rule_spans[-1][1] <= start:
                rule_spans.pop()
            if rule_spans and rule_spans[-1][0] < stop:
                continue
            if not _eligible_literal(text, match, provider_formats):
                continue
        decision = score(text, start, stop) if hybrid else 0
        if reviewing and not decision:
            # v4 rechecks only leads that could be references, examples or labels.
            left = text[max(0, start - 48):start]
            if not (_META_WORD.search(left) or _EXAMPLE.search(left) or _LOOKUP.search(left)
                    or _SIGNAL.search(match[0])):
                continue
        if not decision:
            vector = tuple(extended_features(text, start, stop, features(text, start, stop), role=True))
            if vector not in scores:
                if len(scores) >= 1024:
                    scores.clear()
                scores[vector] = margin(vector, role)
            accept = scores[vector] >= (-_ROLE_MARGIN if reviewing else _ROLE_MARGIN)
        else:
            accept = decision > 0
        if accept:
            yield prior if reviewing else match
        if accept or reviewing:
            end = stop
        if reviewing:
            prior = next(initial, None)
    if prior:
        yield prior
    yield from initial
