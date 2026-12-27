"""Regression checks for the synthetic context benchmark."""
from collections import Counter
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from scripts.benchmark_cases import assignments, holdout, public, transfer
from scripts.benchmark_context import (
    FROZEN_SHA256, SEED, Record, byte_span, challenge, fingerprint, measure, transitions,
)


class ChallengeTest(unittest.TestCase):
    def test_seed_reproducibility_and_frozen_shape(self):
        rows = list(challenge())
        self.assertEqual(fingerprint(rows), FROZEN_SHA256['context'])
        self.assertEqual(fingerprint(assignments.assignment_cases(Record)), FROZEN_SHA256['assignments'])
        self.assertEqual(fingerprint(transfer.generate()), FROZEN_SHA256['transfer'])
        self.assertEqual(fingerprint(holdout.generate(Record)), FROZEN_SHA256['holdout'])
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

    def test_equal_totals_cannot_hide_lost_targets_and_new_control_alarms(self):
        row = Record('test', 'positive', 'abcdefghij', ((0, 4), (6, 10)))
        before, after = [], []
        measure(row, {(0, 4)}, before)
        measure(row, {(6, 10)}, after)
        changes = transitions(''.join(before) + 'QA', ''.join(after) + 'AQ')
        self.assertEqual(changes, {'exact_gained': 1, 'exact_lost': 1, 'complete_lost': 1,
                                   'new_alarms': 1, 'cleared_alarms': 1})
        self.assertEqual(transitions('E', 'C')['exact_lost'], 1)
        self.assertEqual(transitions('C', 'P')['complete_lost'], 1)
        for invalid in ('', 'P', 'X'):
            with self.assertRaises(ValueError):
                transitions(invalid, 'A')
        with self.assertRaises(ValueError):
            transitions('E', 'X')

    def test_external_suites_reject_unknown_bytes_before_parsing_or_opening_paths(self):
        with tempfile.TemporaryDirectory() as root:
            source = Path(root) / 'input'
            source.write_text('{"files":[{"path":"missing"}]}')
            for name in public.DIGESTS:
                with self.assertRaisesRegex(ValueError, "revision"):
                    list(public.documents(name, source))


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
