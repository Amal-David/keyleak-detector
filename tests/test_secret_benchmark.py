import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from scripts.benchmark_secrets import compare, creddata_labels, score, stage_snippets


class SecretBenchmarkTests(unittest.TestCase):
    def test_document_metrics_count_alerts_on_any_line_once_without_crediting_unknown_inputs(self):
        labels = {(Path("a"), 1): True, (Path("b"), 1): False}
        hits = [(Path(name), line) for name, line in [("a", 4), ("a", 5), ("b", 2), ("other", 1)]]
        result = score(labels, hits, file_level=True)
        self.assertEqual((result["tp"], result["fp"], result["unlabelled"]), (1, 1, 1))

    def test_comparison_cannot_silently_score_rules_twice(self):
        path = Path("/corpus/app.txt")
        report = dict(scanner_version="0.9.1", coverage={"status": "complete"}, findings=[])
        wrong_model = dict(report, scan_manifest={"options": {"context_model": "keyleak-gbt-v4"}})
        with patch("scripts.benchmark_secrets.run", side_effect=[
            json.dumps(report), json.dumps(report), json.dumps(wrong_model),
            json.dumps(report), json.dumps(report), json.dumps(report),
            "8.30.1", "[]", "1.5.9", "[]",
        ]) as run:
            result = compare(path.parent, {(path, 1): True}, context_model=True, hybrid_model=True, provider_formats=True)
        self.assertNotIn("--context-model", run.call_args_list[0].args[0])
        self.assertIn("--context-model", run.call_args_list[1].args[0])
        self.assertIn("error", result["keyleak_model"])
        self.assertIn("--hybrid-model", run.call_args_list[2].args[0])
        self.assertIn("error", result["keyleak_hybrid"])
        self.assertNotIn("--context-model", run.call_args_list[3].args[0])
        self.assertIn("--provider-formats", run.call_args_list[3].args[0])
        self.assertIn("--provider-formats", run.call_args_list[5].args[0])
        self.assertIn("--hybrid-model", run.call_args_list[5].args[0])
        self.assertIn("error", result["keyleak_hybrid_combined"])
        self.assertIn("error", result["keyleak_formats"])
        self.assertIn("error", result["keyleak_combined"])

    def test_missing_scanner_does_not_erase_other_scores_or_expose_output(self):
        path = Path("/corpus/app.txt")
        keyleak = dict(scanner_version="0.9.1", coverage={"status": "complete"},
                       findings=[dict(source=str(path), evidence={"line": 1})])
        credsweeper = [{"line_data_list": [dict(path=str(path), line_num=1, value="private")]}]
        with patch("scripts.benchmark_secrets.run", side_effect=[
            json.dumps(keyleak), FileNotFoundError(), "1.5.9", json.dumps(credsweeper) + "\nsummary",
        ]):
            result = compare(path.parent, {(path, 1): True})
        self.assertIn("error", result["gitleaks"])
        self.assertEqual(result["keyleak"]["tp"], 1)
        self.assertEqual(result["credsweeper"]["tp"], 1)
        self.assertNotIn("private", json.dumps(result))

    def test_matches_are_unique_per_labelled_line_and_unknowns_are_not_false_alarms(self):
        a, b = Path("a"), Path("b")
        labels = {(a, 1): True, (a, 2): False, (b, 1): True, (b, 2): False}
        result = score(labels, [(a, 1), (a, 1), (a, 2), (a, 3)])
        self.assertEqual(result, dict(tp=1, fp=1, fn=1, tn=1, unlabelled=1,
                                      precision=0.5, recall=0.5, f1=0.5))
        self.assertIsNone(score(labels, [])["precision"])

    def test_snippet_line_numbers_follow_character_offsets_and_keep_negatives(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "test.jsonl"
            source.write_text(json.dumps({"text": "é\nabc", "spans": [
                {"start": 2, "end": 5, "label": "SECRET_TOKEN"},
            ]}) + "\n" + json.dumps({"text": "ordinary", "spans": []}) + "\n" + json.dumps({
                "text": "password line", "spans": [{"start": 0, "end": 8, "label": "SECRET_PASSWORD"}],
            }))
            labels = stage_snippets(source, root)
            self.assertEqual([line for (_, line), value in labels.items() if value], [2, 1])
            self.assertEqual(len(labels), 4)

    def test_pstu_only_scans_credential_text_and_keeps_original_line_numbers(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "data.jsonl"
            source.write_text(json.dumps({"category": "pii"}) + "\n" + json.dumps({
                "category": "credential", "secret": "question\nanswer", "secret_value": "answer",
                "instruction": "ignore", "decoys": ["ignore"],
            }))
            labels = stage_snippets(source, root, pstu=True)
            self.assertEqual(labels, {(root / "1.txt", 1): False, (root / "1.txt", 2): True})
            self.assertEqual((root / "1.txt").read_text(), "question\nanswer")
            self.assertFalse((root / "0.txt").exists())

    def test_creddata_requires_prepared_files_and_keeps_positive_on_mixed_line(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            (root / "meta").mkdir()
            (root / "data").mkdir()
            (root / "meta" / "a.csv").write_text(
                "FilePath,LineStart,GroundTruth\ndata/a.py,1,T\ndata/a.py,1,F\ndata/a.py,2,X\n"
            )
            with self.assertRaises(ValueError):
                creddata_labels(root)
            path = root / "data" / "a.py"
            path.write_text("one\ntwo\n")
            self.assertEqual(creddata_labels(root), {(path, 1): True, (path, 2): False})
