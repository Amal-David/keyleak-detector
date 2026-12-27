"""Count finding start lines on a pinned synthetic archive. No identity or precision claims.

The control family also contains positives. Only UTF-8 source text reaches scan_text.
https://github.com/umashankarak/secret-scanner-obfuscation-benchmark/tree/15eb47c4c7b3b359a3ae28436569160137948d85
"""
import argparse
from collections import Counter, defaultdict
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import sys
from zipfile import ZipFile

DIGEST = '8a7e1826c901ace950971e36a269688800d9f27ae452b45f69e946e6f128cf77'
EXPECTED_CASES = 14_040


def load_cases(path):
    data = path.read_bytes()
    if sha256(data).hexdigest() != DIGEST:
        raise ValueError('Unexpected archive SHA-256')
    cases = []
    with ZipFile(BytesIO(data)) as archive:
        rows = json.loads(archive.read('manifest.json'))
        files = [name for name in archive.namelist() if not name.endswith('/') and name != 'manifest.json']
        if len(files) != EXPECTED_CASES or len(rows) != EXPECTED_CASES or len({r['id'] for r in rows}) != EXPECTED_CASES:
            raise ValueError('Unexpected sample count or duplicate ID')
        unique = set(files)
        if len(unique) != EXPECTED_CASES or {'corpus/' + r['file'] for r in rows} != unique:
            raise ValueError('Manifest and archive disagree')
        for row in rows:
            text = archive.read('corpus/' + row['file']).decode('utf-8')
            primary = row['expected_line']
            lines = {part['line'] for part in row.get('components', [])} or {primary}
            if primary not in lines or not all(type(n) is int and 1 <= n <= text.count('\n') + 1 for n in lines):
                raise ValueError('Invalid line labels')
            cases.append((row['family'], text, primary, lines))
    return cases


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('archive', type=Path)
    parser.add_argument('--source', type=Path, default=Path(__file__).resolve().parents[1])
    args = parser.parse_args()
    cases = load_cases(args.archive)
    root = args.source.resolve()
    sys.path.insert(0, str(root))
    from keyleak import local_scanner
    from keyleak.detectors import CONTEXT_CREDENTIAL, detectors_for_categories
    from keyleak.redaction import new_run_salt

    if Path(local_scanner.__file__).resolve() != root / 'keyleak/local_scanner.py':
        raise RuntimeError('Wrong scanner source')
    sources = {name: sha256((root / 'keyleak' / name).read_bytes()).hexdigest()
               for name in ('local_scanner.py', 'detectors.py', 'context_model.py', 'context_model.json')}
    rules = detectors_for_categories(('logs', 'text'), ('leak',))
    modes = {}
    for mode, detectors in [('rules', rules), ('model', rules + [CONTEXT_CREDENTIAL])]:
        groups, salt = defaultdict(Counter), new_run_salt()
        for family, text, primary, lines in cases:
            matches = local_scanner.scan_text(text, 'stdin', detectors, run_salt=salt)
            hits = {match.evidence.line for match in matches}
            groups[family].update(files=1, any_file=int(bool(hits)), expected_line=int(primary in hits),
                                  any_labelled_line=int(bool(hits & lines)), all_labelled_lines=int(lines <= hits))
        totals = Counter()
        for counts in groups.values():
            totals.update(counts)
        modes[mode] = {'all': totals, 'families': groups}
    print(json.dumps(dict(sha256=DIGEST, sources=sources, modes=modes), indent=2, sort_keys=True))
