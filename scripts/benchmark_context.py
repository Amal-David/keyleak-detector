"""Benchmark offline scan_text on fixed synthetic records. Emit aggregate counts only.

Run from a source checkout, optionally adding --provider-formats with the formats
extra installed. Complete requires one finding covering an entire target. Partial
means any other overlap. Ambiguous records are excluded from recall and controls.
Baseline comparisons require the same scorer and flag new disjoint findings on
positive records even when another unrelated finding disappears.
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
from scripts.benchmark_cases import (
    applications, assignments, communications, development, exam, fresh, generalization,
    holdout, noise, panel, public, reserve, transfer, validation,
)

if Path(local_scanner.__file__).resolve() != ROOT / 'keyleak/local_scanner.py':
    raise RuntimeError('Use the local KeyLeak source checkout')

FROZEN_SHA256 = {
    'context': '92f3f479f733e277c52146c39c2467d641556dda0f39cfe601fe601a60953c55',
    'assignments': '133383fcb4d7c0985e30c0fd0c15df60d6eab70d5250b6e22d43076e52cb8bf7',
    'transfer': '37fce26f20a6654b242c1bd5ced7aa68833226418da3982dbaf5e3b1ae1b9fb9',
    'holdout': '9b5506d9ee5b0ac368f8276a7f7abfe66b46ecfe1e0d58a442c26431b118325a',
    'validation': '7b795410a00dc7cc58b06dc7614ad9dfdd507f84c07db6a48a4cab6425e1c956',
    'reserve': '142fca3b691d5266bb5836a8472ff13826f9b73014c713bc0dd2b9a4ce1f41fb',
    'generalization': '9859303a33b63c32b754e292f3561ea1f89926de7fb0652931a330b41004c311',
    'noise': 'c60fc0067057d2f4b211b7f8378e034a75b4590442023710e122ba92cda1718a',
    'panel': '710b102318bd1fa6a19a4e41108566844480e28bd7653667ac1516b638524596',
    'exam': '15f9395d4be9db3b580f7dd9ff9bc7c624ae962c5ab1214bdc304f04fa135a31',
    'fresh': '7b00ec35f509c034d46f0495f627482ada0af814d4a5e70b0ec8d6481b8e63c4',
    'applications': 'a4f2a647b4bd48d80871b35feee0ecff9b86d02bf2f425a5b8794c3641e2a26c',
    'communications': '7cfcfb7146431fb87ba6f88e007e319a71d2ef81c6e1a72d2215422c7bb2903b',
    'development': 'e1792b5657eeb26a9e70ca6ab1338c0b9aa018a48db06eb6106f351f1d25840c',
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


def measure(item, spans, outcomes=None, unrelated=None):
    # Count controls per record, positives per occurrence.
    if item.kind != 'positive':
        if outcomes is not None and item.kind == 'control':
            outcomes.append('A' if spans else 'Q')
        return Counter({item.kind: 1, item.kind + '_alerts': int(bool(spans))})
    result = Counter(positive=1, targets=len(item.targets), positive_alerts=int(bool(spans)),
                     complete=0, partial=0, missed=0, exact=0)
    result['extra_spans'] = 0
    for a, b in spans:
        if not any(b > left and a < right for left, right in item.targets):
            result['extra_spans'] += 1
            if unrelated is not None:
                unrelated.append((a, b))
    for left, right in item.targets:
        exact = (left, right) in spans
        result['exact'] += exact
        if any(a <= left and b >= right for a, b in spans):
            result['complete'] += 1
            outcome = 'E' if exact else 'C'
        elif any(b > left and a < right for a, b in spans):
            result['partial'] += 1
            outcome = 'P'
        else:
            result['missed'] += 1
            outcome = 'M'
        if outcomes is not None:
            outcomes.append(outcome)
    result['all_complete'] = int(result['complete'] == len(item.targets))
    return result


def evaluate(items, extras):
    detectors = detectors_for_categories(('logs', 'text'), ('leak',)) + list(extras)
    salt = new_run_salt()
    totals, high, groups = Counter(), Counter(), defaultdict(Counter)
    outcomes, extra_ids = [], []
    coverage = dict(attempted=0, failed=0, reasons=[])
    for index, item in enumerate(items):
        matches = local_scanner.scan_text(item.text, 'stdin', detectors, run_salt=salt,
                                          byte_offset_base=0, byte_offset_width=1, coverage=coverage)
        spans, blocks = set(), set()
        for match in matches:
            evidence = match.evidence
            span = byte_span(item.text, evidence.byte_offset, evidence.byte_length)
            spans.add(span)
            if SEVERITY_ORDER[match.severity] >= SEVERITY_ORDER['high']:
                blocks.add(span)
        unrelated = []
        counts = measure(item, spans, outcomes, unrelated)
        # Pair by record and byte range without exporting text or locations.
        extra_ids.extend(sha256(f'{index}:{a}:{b}'.encode()).hexdigest() for a, b in unrelated)
        totals.update(counts)
        high.update(measure(item, blocks))
        groups[item.scenario].update(counts)
    if coverage['failed']:
        raise RuntimeError('Failed format checks, aggregate result withheld')
    return {'all': totals, 'high_or_above': high, 'groups': groups,
            'outcomes': ''.join(outcomes), 'extra_ids': sorted(extra_ids)}


def transitions(before, after):
    """Pair by target/control position in an identical frozen suite."""
    if len(before) != len(after):
        raise ValueError('Mismatched outcome counts')
    counts = Counter(exact_gained=0, exact_lost=0, complete_lost=0, new_alarms=0, cleared_alarms=0)
    for old, new in zip(before, after):
        if old not in 'ECPMAQ' or new not in 'ECPMAQ' or (old in 'AQ') != (new in 'AQ'):
            raise ValueError('Mismatched outcome types')
        counts['exact_gained'] += old != 'E' and new == 'E'
        counts['exact_lost'] += old == 'E' and new != 'E'
        counts['complete_lost'] += old in 'EC' and new not in 'EC'
        counts['new_alarms'] += old == 'Q' and new == 'A'
        counts['cleared_alarms'] += old == 'A' and new == 'Q'
    return counts


def checked_extra_ids(stats):
    outcomes = Counter(stats['outcomes'])
    ids = set(stats['extra_ids'])
    totals = Counter(stats['all'])
    groups = Counter()
    for counts in stats['groups'].values():
        groups.update(counts)
    expected = dict(exact=outcomes['E'], complete=outcomes['E'] + outcomes['C'],
                    partial=outcomes['P'], missed=outcomes['M'], control_alerts=outcomes['A'],
                    control=outcomes['A'] + outcomes['Q'], extra_spans=len(ids))
    expected['targets'] = len(stats['outcomes']) - expected['control']
    if (len(ids) != len(stats['extra_ids']) or totals != groups
            or any(totals[key] != value for key, value in expected.items())):
        raise ValueError('Benchmark totals disagree with groups or paired outcomes')
    return ids


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--suite', choices=[*FROZEN_SHA256, 'tamarillo', 'weio'], default='context')
    parser.add_argument('--input', type=Path, help='Pinned synthetic JSONL for an external suite')
    parser.add_argument('--baseline', type=Path, help='Prior JSON from the same suite and scanner modes')
    parser.add_argument('--provider-formats', action='store_true', help='Also score the optional formats engine')
    args = parser.parse_args()
    if args.suite in public.DIGESTS:
        if not args.input:
            parser.error('The external suite requires --input')
        items = []
        for group, text, positive, spans in public.documents(args.suite, args.input):
            targets = tuple(byte_span(text, start, end - start) for start, end in spans)
            items.append(Record(group, 'positive' if positive else 'control', text, targets))
        digest = fingerprint(items)
    elif args.input:
        parser.error('Only external suites accept --input')
    elif args.suite == 'transfer':
        # The independent evaluator sealed this set in its original schema.
        cases = list(transfer.generate())
        digest = fingerprint(cases)
        items = [Record(f'{c.family}/{c.scenario}', 'positive' if c.span else 'control',
                        c.document, (c.span,) if c.span else ()) for c in cases]
    else:
        generators = {'holdout': holdout.generate, 'validation': validation.generate,
                      'reserve': reserve.generate, 'assignments': assignments.assignment_cases,
                      'generalization': generalization.generate, 'noise': noise.generate,
                      'panel': panel.generate, 'exam': exam.generate, 'fresh': fresh.generate,
                      'applications': applications.generate, 'communications': communications.generate,
                      'development': development.generate}
        items = list(challenge() if args.suite == 'context' else generators[args.suite](Record))
        digest = fingerprint(items)
    freeze = dict(suite=args.suite, records=len(items), sha256=digest)
    if args.suite in public.DIGESTS:
        freeze['input_sha256'] = public.DIGESTS[args.suite]
    elif digest != FROZEN_SHA256[args.suite]:
        raise ValueError('Challenge changed since freeze')
    modes = {'rules': (), 'model': (CONTEXT_CREDENTIAL,)}
    provider = None
    if args.provider_formats:
        provider = require_provider_formats().__version__
        modes.update(formats=(PROVIDER_FORMAT,), both=(PROVIDER_FORMAT, CONTEXT_CREDENTIAL))
    hashes = {path: sha256((ROOT / 'keyleak' / path).read_bytes()).hexdigest()
              for path in ('detectors.py', 'local_scanner.py', 'context_model.py', 'context_model.json')}
    hashes['benchmark_context.py'] = sha256(Path(__file__).read_bytes()).hexdigest()
    result = {'freeze': freeze, 'sources': hashes, 'provider': provider}
    if args.baseline:
        prior = json.loads(args.baseline.read_text())
        if prior['sources'].get('benchmark_context.py') != hashes['benchmark_context.py']:
            parser.error('Regenerate the baseline with the same benchmark script')
        if prior['freeze'] != freeze or prior['modes'].keys() != modes.keys() or prior['provider'] != provider:
            parser.error('Baseline inputs, modes or provider version differ')
        result['baseline_sources'] = prior['sources']
    result['modes'] = {name: evaluate(items, extras) for name, extras in modes.items()}
    regression = False
    if args.baseline:
        for name, stats in result['modes'].items():
            old = prior['modes'][name]
            before, after = checked_extra_ids(old), checked_extra_ids(stats)
            changes = transitions(old['outcomes'], stats['outcomes'])
            changes['new_extra_spans'] = len(after - before)
            changes['cleared_extra_spans'] = len(before - after)
            stats['changes'] = changes
            regression |= any(changes[key] for key in ('exact_lost', 'complete_lost', 'new_alarms', 'new_extra_spans'))
    print(json.dumps(result, sort_keys=True, indent=2))
    return 2 if regression else 0


if __name__ == '__main__':
    raise SystemExit(main())
