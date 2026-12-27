"""Regression checks for the synthetic context benchmark."""
from collections import Counter
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from scripts.benchmark_cases import assignments, transfer
from scripts.benchmark_context import FROZEN_SHA256, SEED, Record, byte_span, challenge, fingerprint, measure


class ChallengeTest(unittest.TestCase):
    def test_seed_reproducibility_and_frozen_shape(self):
        rows = list(challenge())
        self.assertEqual(fingerprint(rows), FROZEN_SHA256['context'])
        self.assertEqual(fingerprint(assignments.assignment_cases(Record)), FROZEN_SHA256['assignments'])
        self.assertEqual(fingerprint(transfer.generate()), FROZEN_SHA256['transfer'])
        self.assertNotEqual(fingerprint(rows), fingerprint(list(challenge(SEED + 1))))
        self.assertEqual(Counter(r.kind for r in rows), dict(positive=320, control=320, ambiguous=30))
        self.assertEqual(len({r.text for r in rows}), len(rows))
        self.assertEqual(sum(len(r.targets) for r in rows), 340)
        self.assertEqual(Counter(r.scenario for r in rows if r.kind == 'positive'),
                         Counter(r.scenario for r in rows if r.kind == 'control'))
        for row in rows:
            self.assertEqual(bool(row.targets), row.kind == 'positive')
            pos = 0
            raw = row.text.encode()
            for left, right in row.targets:
                self.assertTrue(pos <= left < right <= len(raw))
                self.assertTrue(bool(raw[left:right].decode()))
                pos = right

    def test_fixed_width_character_offsets_become_utf8_byte_ranges(self):
        self.assertEqual(byte_span('🌒 abcé北', 2, 5), (5, 13))
        with self.assertRaises(ValueError):
            byte_span('abc', 2, 2)

    def test_full_coverage_requires_one_containing_span(self):
        row = Record('unit', 'positive', '0123456789', ((1, 4), (6, 9)))
        stats = measure(row, {(0, 4), (6, 7), (7, 9), (4, 6)})
        self.assertEqual([stats[k] for k in ('complete', 'exact', 'partial', 'extra_spans', 'all_complete')],
                         [1, 0, 1, 1, 0])
        self.assertEqual(measure(row, {(1, 4)})['missed'], 1)
        self.assertEqual(measure(row, {(1, 4), (6, 9)})['exact'], 2)

    def test_unknown_alerts_never_become_false_alarms(self):
        spans = {(0, 2), (3, 4)}
        self.assertEqual(measure(Record('unit', 'ambiguous', 'abcd'), spans),
                         {'ambiguous': 1, 'ambiguous_alerts': 1})
        self.assertEqual(measure(Record('unit', 'control', 'abcd'), spans),
                         {'control': 1, 'control_alerts': 1})


class ExperimentBoardTests(unittest.TestCase):
    def test_each_reader_can_resume_with_only_its_channel_and_broadcasts(self):
        script = Path(__file__).resolve().parents[1] / 'scripts' / 'experiment_board.py'
        with tempfile.TemporaryDirectory() as root:
            db = Path(root) / 'board.sqlite3'
            command = [sys.executable, str(script), '--db', str(db)]
            for channel in ('model', 'all', 'speed', 'model'):
                subprocess.run([*command, 'post', 'review', channel, 'Snapshot verified'],
                               check=True, capture_output=True)
            lines = subprocess.check_output([*command, 'read', 'model', '--after', '1']).splitlines()
            self.assertEqual([(row['id'], row['channel']) for row in map(json.loads, lines)],
                             [(2, 'all'), (4, 'model')])
            self.assertEqual(db.stat().st_mode & 0o077, 0)
