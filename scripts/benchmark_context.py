"""Benchmark offline scan_text on fixed synthetic records. Emit aggregate counts only.

Run from a source checkout, optionally adding --provider-formats with the formats
extra installed. Complete requires one finding covering an entire target. Partial
means any other overlap. Ambiguous records are excluded from recall and controls.
Repeated templates and values make these stress cases unsuitable for estimating
production precision or prevalence. Public fixtures cannot be a blind holdout.
"""
import argparse
import json
import string
import sys
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass
from hashlib import sha256
from pathlib import Path
from random import Random

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from keyleak import local_scanner
from keyleak.detectors import CONTEXT_CREDENTIAL, PROVIDER_FORMAT, detectors_for_categories, require_provider_formats
from keyleak.models import SEVERITY_ORDER
from keyleak.redaction import new_run_salt
from scripts.benchmark_cases import assignments, transfer

if Path(local_scanner.__file__).resolve() != ROOT / 'keyleak/local_scanner.py':
    raise RuntimeError('Use the local KeyLeak source checkout')

FROZEN_SHA256 = {
    'context': '92f3f479f733e277c52146c39c2467d641556dda0f39cfe601fe601a60953c55',
    'assignments': '133383fcb4d7c0985e30c0fd0c15df60d6eab70d5250b6e22d43076e52cb8bf7',
    'transfer': '37fce26f20a6654b242c1bd5ced7aa68833226418da3982dbaf5e3b1ae1b9fb9',
}
SEED = 9307157
REPEATS = 10


@dataclass(frozen=True)
class Record:
    scenario: str
    kind: str
    text: str
    # Half-open UTF-8 byte ranges, excluding field names and surrounding quotes.
    targets: tuple[tuple[int, int], ...] = ()


def challenge(seed=SEED):
    rng = Random(seed)
    letters = string.ascii_letters + string.digits
    words = "hazel fountain pebble cabin apricot bronze river dune lemon spring glass clay".split()

    def draw(n, alphabet=letters):
        return ''.join(rng.choices(alphabet, k=n))

    for _ in range(REPEATS):
        password = draw(6) + '!' + draw(6) + draw(2, string.digits)
        opaque = draw(31)
        number = draw(6, string.digits)
        spaced = number[:3] + ' ' + number[3:]
        phrase = ' '.join(rng.sample(words, 4))
        padded = draw(29) + '+/' + draw(11) + '=='
        unicode_pw = draw(5) + 'é北' + draw(6) + '!'
        punctuation = draw(7) + ':^,;' + draw(7)
        browse = draw(32, 'abcdef0123456789')
        uuid = f'{browse[:8]}-{browse[8:12]}-4{browse[13:16]}-9{browse[17:20]}-{browse[20:]}'
        sample = draw(36)
        pad = 'job=import stage=resolve ' * 99
        # Each marker identifies a sensitive occurrence, even if an identical string repeats.
        rows = (
            ('env', 'export STAGING_DB_PASSWORD=§0§', 'export BUILD_ARTIFACT_ID=§0§', password),
            ('json', '{"credentials":{"password":"§0§"}}', '{"artifact":{"revision":"§0§"}}', opaque),
            ('yaml', "  db-password: '§0§' # primary", "  cache-tag: '§0§' # primary", password),
            ('toml', 'auth.passphrase = "§0§"', 'theme.description = "§0§"', phrase),
            ('xml', '<password>§0§</password>', '<documentID>§0§</documentID>', password),
            ('cli', 'backup --password "§0§" --quiet', 'backup --snapshot "§0§" --quiet', password),
            ('py', 'connect(user="worker", password="§0§")', 'connect(user="worker", trace_id="§0§")', password),
            ('js', "const config = {clientSecret: '§0§'}", "const config = {clientId: '§0§'}", opaque),
            ('sql', "ALTER ROLE worker PASSWORD '§0§';", "SELECT '§0§' AS release_id;", password),
            ('natural', 'The new login password is §0§.', 'The new ticket reference is §0§.', password),
            ('locale', 'Contraseña de acceso: §0§', 'Número de envío: §0§', password),
            ('pin', 'Account access PIN: §0§', 'Mailbox number: §0§', number[:4]),
            ('otp', 'One-time login code: §0§', 'Order tracking code: §0§', number),
            ('groups', 'Your verification code is §0§.', 'Your parcel number is §0§.', spaced),
            ('phrase', 'Unlock passphrase: §0§', 'Palette description: §0§', phrase),
            ('punct', 'password="§0§"', 'build_label="§0§"', punctuation),
            ('unicode', 'password="§0§"', 'artifact="§0§"', unicode_pw),
            ('utf8', '🌒 勤務 | password="§0§"', '🌒 勤務 | artifact="§0§"', password),
            ('header', 'Authorization: Bearer §0§', 'X-Correlation-ID: §0§', opaque),
            ('cookie', 'Set-Cookie: sessionid=§0§; HttpOnly; Secure', 'Set-Cookie: layoutId=§0§; Secure', opaque),
            ('query', 'GET /sync?access_token=§0§&limit=5', 'GET /sync?cursor=§0§&limit=5', opaque),
            ('dsn', 'postgresql://worker:§0§@db.invalid:5432/app', 'postgresql://worker@db.invalid:5432/§0§', password),
            ('padding', 'client_secret="§0§"', 'file_digest="§0§"', padded),
            ('uuid', 'api_key = "§0§"', 'request_id = "§0§"', uuid),
            ('hex', 'signing_secret=§0§', 'object_md5=§0§', browse),
            ('provider', '§0§', 'ref_' + sample, 'ghp_' + sample),
            ('long', pad + 'password=§0§', pad + 'artifact=§0§', password),
            ('crlf', 'password=§0§\r\n', 'artifact=§0§\r\n', password),
            ('repeat', 'password=§0§ password=§0§', 'artifact=§0§ artifact=§0§', password),
            ('dual', 'password=§0§; Authorization: Bearer §1§', 'artifact=§0§; X-Request-ID: §1§', password, opaque),
            ('neighbor', 'password=§0§ request_id=' + opaque, 'password=REDACTED request_id=' + opaque, password),
            ('reference', 'db.password="§0§"', 'db.password="${STAGING_PASSWORD}" # revision ' + opaque, password),
        )
        for name, literal, control, *values in rows:
            targets = []
            text = ''
            for index, piece in enumerate(literal.split('§')):
                if index % 2:
                    start = len(text.encode())
                    text += values[int(piece)]
                    targets.append((start, len(text.encode())))
                else:
                    text += piece
            for index, value in enumerate(values):
                control = control.replace(f'§{index}§', value)
            if not targets or '§' in control or text == control:
                raise ValueError('Malformed contrast pair')
            yield Record(name, 'positive', text, tuple(targets))
            yield Record(name, 'control', control)

        # An isolated identifier, a token-shaped label and a quoted demo password
        # cannot reliably establish whether a credential has been disclosed.
        yield Record('bare', 'ambiguous', opaque)
        yield Record('unknown', 'ambiguous', 'token=' + uuid)
        yield Record('demo', 'ambiguous', f'Example password: "{password}"')


def fingerprint(records):
    raw = json.dumps([asdict(r) for r in records], sort_keys=True, separators=(',', ':'))
    return sha256(raw.encode()).hexdigest()


def byte_span(text, start, length):
    # scan_text(base=0, width=1) indexes Python text units for this path.
    if start < 0 or length <= 0 or start + length > len(text):
        raise ValueError('Invalid finding range')
    left = len(text[:start].encode())
    return left, left + len(text[start:start + length].encode())


def measure(item, spans):
    # Count controls per record, positives per occurrence.
    if item.kind != 'positive':
        return Counter({item.kind: 1, item.kind + '_alerts': int(bool(spans))})
    result = Counter(positive=1, targets=len(item.targets), positive_alerts=int(bool(spans)),
                     complete=0, partial=0, missed=0, exact=0)
    result['extra_spans'] = sum(not any(b > l and a < r for l, r in item.targets) for a, b in spans)
    for left, right in item.targets:
        if (left, right) in spans:
            result['exact'] += 1
        if any(a <= left and b >= right for a, b in spans):
            result['complete'] += 1
        elif any(b > left and a < right for a, b in spans):
            result['partial'] += 1
        else:
            result['missed'] += 1
    result['all_complete'] = int(result['complete'] == len(item.targets))
    return result


def evaluate(items, extras):
    detectors = detectors_for_categories(('logs', 'text'), ('leak',)) + list(extras)
    salt = new_run_salt()
    totals, high, groups = Counter(), Counter(), defaultdict(Counter)
    coverage = dict(attempted=0, failed=0, reasons=[])
    for item in items:
        matches = local_scanner.scan_text(item.text, 'stdin', detectors, run_salt=salt,
                                          byte_offset_base=0, byte_offset_width=1, coverage=coverage)
        spans, blocks = set(), set()
        for match in matches:
            evidence = match.evidence
            span = byte_span(item.text, evidence.byte_offset, evidence.byte_length)
            spans.add(span)
            if SEVERITY_ORDER[match.severity] >= SEVERITY_ORDER['high']:
                blocks.add(span)
        counts = measure(item, spans)
        totals.update(counts)
        high.update(measure(item, blocks))
        groups[item.scenario].update(counts)
    if coverage['failed']:
        raise RuntimeError('Failed format checks, aggregate result withheld')
    return {'all': totals, 'high_or_above': high, 'groups': groups}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--suite', choices=FROZEN_SHA256, default='context')
    parser.add_argument('--provider-formats', action='store_true', help='Also score the optional formats engine')
    args = parser.parse_args()
    if args.suite == 'transfer':
        # The independent evaluator sealed this set in its original schema.
        cases = list(transfer.generate())
        digest = fingerprint(cases)
        items = [Record(f'{c.family}/{c.scenario}', 'positive' if c.span else 'control',
                        c.document, (c.span,) if c.span else ()) for c in cases]
    else:
        items = list(assignments.assignment_cases(Record) if args.suite == 'assignments' else challenge())
        digest = fingerprint(items)
    freeze = dict(suite=args.suite, records=len(items), sha256=digest)
    if digest != FROZEN_SHA256[args.suite]:
        raise ValueError('Challenge changed since freeze')
    modes = {'rules': (), 'model': (CONTEXT_CREDENTIAL,)}
    provider = None
    if args.provider_formats:
        provider = require_provider_formats().__version__
        modes.update(formats=(PROVIDER_FORMAT,), both=(PROVIDER_FORMAT, CONTEXT_CREDENTIAL))
    hashes = {path: sha256((ROOT / 'keyleak' / path).read_bytes()).hexdigest()
              for path in ('detectors.py', 'local_scanner.py', 'context_model.py', 'context_model.json')}
    print(json.dumps({'freeze': freeze, 'sources': hashes, 'provider': provider,
                      'modes': {name: evaluate(items, extras) for name, extras in modes.items()}},
                     sort_keys=True, indent=2))


if __name__ == '__main__':
    main()
