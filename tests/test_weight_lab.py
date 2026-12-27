"""Programmed weight semantics and experiment safeguards."""

import itertools
import json
from pathlib import Path
import unittest

from scripts.weight_lab import compare, program, tagger


class WeightLabTests(unittest.TestCase):
    def test_programmed_network_is_exact_on_all_binary_feature_vectors(self):
        weights = program.compile_weights()
        saved = Path(program.__file__).with_name("program.json")
        self.assertEqual(json.loads(saved.read_text()), weights)
        for bits in itertools.product((0, 1), repeat=15):
            direct = sum(
                score for score, required, excluded in program.UNITS
                if all(bits[i] for i in required) and not any(bits[i] for i in excluded)
            )
            output = program.dot(program.hidden_state(bits, weights), weights["output"])
            self.assertEqual(output, direct, bits)

    def test_same_literal_changes_score_under_metadata_and_reference_names(self):
        model = program.Program(program.compile_weights())
        literal = "Zf4xp" + "c9y7Yx4wR7iQ"
        for name, positive in (("password", True), ("apiKey", True), ("api_key_id", False),
                               ("password hash", False), ("example token", False), ("process.env", False)):
            text = f'{name} = "{literal}"'
            self.assertEqual(model(text, text.index(literal), len(text) - 1) >= 4, positive, name)

    def test_sequence_decoder_chooses_two_disjoint_spans_over_one_local_best(self):
        # Intervals [0,5), [0,10), [5,12) in increasing end order.
        scores = [(0, 5), (0, 9), (1, 5)]
        self.assertEqual(tagger.decode(scores), {0, 2})
        self.assertEqual(tagger.decode(scores, penalty=2), {1})
        self.assertEqual(tagger.decode(scores, penalty=9), set())

    def test_add_on_keeps_the_protected_span_even_with_a_higher_scoring_overlap(self):
        prior = {(0, 12)}
        result = compare.add_spans(prior, [((5, 17), 100), ((12, 20), 10)])
        self.assertEqual(result, {(0, 12), (12, 20)})
        self.assertEqual(prior, {(0, 12)})

    def test_blocked_arcs_do_not_conflict_with_the_allowed_alternative(self):
        text = "FIELD=abcD1234Zxy"
        arcs = tagger.graph(text, {(0, 6)})
        self.assertEqual([a[:3] for a in arcs], [(6, len(text), 0)])
        self.assertEqual(tagger.decode(tagger.arc_scores(arcs, {}), penalty=-1), {0})
