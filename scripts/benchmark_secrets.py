"""Compare three local scanners on labelled, synthetic or obfuscated files."""

import argparse
import csv
import hashlib
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from keyleak.models import ContextModel
from scripts.benchmark_cases import public


def score(labels, predictions, *, file_level=False):
    hits = set(predictions)
    if file_level:
        hits = {(path, 1) for path, _ in hits}
    positives = {key for key, value in labels.items() if value}
    negatives = labels.keys() - positives
    tp, fp = len(hits & positives), len(hits & negatives)
    fn = len(positives) - tp
    return dict(tp=tp, fp=fp, fn=fn, tn=len(negatives) - fp, unlabelled=len(hits - labels.keys()),
                precision=tp / (tp + fp) if tp + fp else None,
                recall=tp / len(positives) if positives else None,
                f1=2 * tp / (2 * tp + fp + fn) if tp + fp + fn else None)


def stage_snippets(source, root, *, pstu=False):
    labels = {}
    with source.open(encoding="utf-8") as stream:
        for index, line in enumerate(stream):
            row = json.loads(line)
            if pstu:
                if row["category"] != "credential":
                    continue
                text, value = row["secret"], row["secret_value"]
                start = text.index(value)
                spans = [{"start": start, "end": start + len(value), "label": "SECRET_TOKEN"}]
            else:
                text, spans = row["text"], row["spans"]
            path = root / f"{index}.txt"
            path.write_text(text, encoding="utf-8")
            for number, content in enumerate(text.split("\n"), 1):
                if content.strip():
                    labels[path, number] = False
            for span in spans:
                start, end = span["start"], span["end"]
                if span["label"] not in {"SECRET_TOKEN", "SECRET_PASSWORD"} or not 0 <= start < end <= len(text):
                    raise ValueError("Invalid secret span")
                labels[path, 1 + text.count("\n", 0, start)] = True
    return labels


def creddata_labels(root):
    labels = {}
    for meta in sorted((root / "meta").glob("*.csv")):
        with meta.open(encoding="utf-8-sig", newline="") as stream:
            for row in csv.DictReader(stream):
                path = (root / row["FilePath"]).resolve()
                key = path, int(row["LineStart"])
                truth = row["GroundTruth"]
                if not path.is_relative_to(root / "data") or not path.is_file():
                    raise ValueError("Missing or invalid CredData source file")
                if truth not in {"T", "F", "X"} or key[1] < 1:
                    raise ValueError("Invalid CredData label")
                labels[key] = truth == "T" or labels.get(key, False)
    return labels


def run(command, *, statuses=(0,)):
    env = {k: v for k, v in os.environ.items() if not k.startswith(("KEYLEAK_", "GITLEAKS_"))}
    result = subprocess.run(command, capture_output=True, env=env, timeout=1800,
                            cwd=Path(__file__).resolve().parents[1])
    if result.returncode not in statuses:
        raise RuntimeError(f"scanner exited {result.returncode}")
    return result.stdout.decode("utf-8").strip()


def compare(root, labels, *, context_model=False, hybrid_model=False, provider_formats=False, file_level=False):
    if not labels:
        raise ValueError("Empty benchmark")
    result = {"files": len({path for path, _ in labels})}
    if file_level:
        result.update(unit="document", positive_files=sum(labels.values()))
    else:
        result["labelled_lines"] = len(labels)
    failures = (OSError, RuntimeError, subprocess.TimeoutExpired, ValueError, KeyError, TypeError)
    modes = {"keyleak": (None, False)}
    if context_model:
        modes["keyleak_model"] = (ContextModel.V4, False)
    if hybrid_model:
        modes["keyleak_hybrid"] = (ContextModel.HYBRID, False)
    if provider_formats:
        modes["keyleak_formats"] = (None, True)
        if context_model:
            modes["keyleak_combined"] = (ContextModel.V4, True)
        if hybrid_model:
            modes["keyleak_hybrid_combined"] = (ContextModel.HYBRID, True)
    for name, (model, formats) in modes.items():
        try:
            command = [sys.executable, "-m", "keyleak.cli", "--offline", "local", str(root),
                       "--launch-profile", "launch-gate", "--json"]
            if formats:
                command.append("--provider-formats")
            if model:
                command.append(model.flag)
            report = json.loads(run(command, statuses=(0, 2)))
            options = report.get("scan_manifest", {}).get("options", {})
            if options.get("context_model") != model or bool(options.get("provider_formats")) != formats:
                raise ValueError("Unexpected scanner configuration")
            predictions = [(Path(f["source"]), f["evidence"]["line"]) for f in report["findings"]]
            result[name] = dict(version=report["scanner_version"], coverage=report["coverage"],
                                **score(labels, predictions, file_level=file_level))
            if model:
                result[name]["model"] = model
            if formats:
                result[name]["formats"] = options["provider_formats"]
        except failures as exc:
            result[name] = {"error": type(exc).__name__}

    try:
        version = run(["gitleaks", "version"])
        report = json.loads(run(["gitleaks", "dir", str(root), "--redact", "--exit-code", "0",
                                 "--report-format", "json", "--report-path", "-"]))
        result["gitleaks"] = dict(version=version, **score(labels, (
            (root / f["File"], f["StartLine"]) for f in report
        ), file_level=file_level))
    except failures as exc:
        result["gitleaks"] = {"error": type(exc).__name__}

    try:
        version = run(["credsweeper", "--version"])
        # Keep CredSweeper's unredacted JSON in the captured pipe. It appends a text summary.
        output = run(["credsweeper", "--path", str(root), "--ml_threshold", "medium",
                      "--save-json", "/dev/stdout"])
        report, _ = json.JSONDecoder().raw_decode(output)
        result["credsweeper"] = dict(version=version, **score(labels, (
            (root / line["path"], line["line_num"]) for f in report for line in f["line_data_list"]
        ), file_level=file_level))
    except failures as exc:
        result["credsweeper"] = {"error": type(exc).__name__}
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(ContextModel.V4.flag, action="store_true", help="Also score KeyLeak with local inference")
    parser.add_argument(ContextModel.HYBRID.flag, action="store_true", help="Also score KeyLeak with the hybrid classifier")
    parser.add_argument("--provider-formats", action="store_true", help="Also score the formats extra separately")
    corpus = parser.add_mutually_exclusive_group(required=True)
    corpus.add_argument("--egemma", type=Path, help="Synthetic eGemma JSONL with labelled spans")
    corpus.add_argument("--pstu", type=Path, help="PSTU synthetic JSONL, credential rows only")
    corpus.add_argument("--creddata", type=Path, help="Prepared CredData root with data/ and meta/")
    for name in public.DIGESTS:
        corpus.add_argument("--" + name, type=Path, help="Pinned synthetic corpus, scored by document")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        snippets = args.egemma or args.pstu
        external = next((name for name in public.DIGESTS if getattr(args, name)), None)
        if external:
            root = Path(tmp).resolve()
            labels = {}
            # Give all tools identical text with no hints from folder names or file suffixes.
            for index, (_, text, positive, _) in enumerate(public.documents(external, getattr(args, external))):
                path = root / f"{index}.txt"
                path.write_bytes(text.encode("utf-8"))
                labels[path, 1] = positive
        elif snippets:
            root = Path(tmp).resolve()
            labels = stage_snippets(snippets, root, pstu=bool(args.pstu))
        else:
            root = args.creddata.resolve() / "data"
            labels = creddata_labels(root.parent)
        result = compare(root, labels, context_model=args.context_model, hybrid_model=args.hybrid_model,
                         provider_formats=args.provider_formats, file_level=bool(external))
        if external:
            result.update(corpus=external, input_sha256=public.DIGESTS[external])
            if external == "javad":
                result["files_sha256"] = public.FILE_DIGEST
        elif snippets:
            result["corpus"] = "PSTU credentials" if args.pstu else "eGemma"
            result["input_sha256"] = hashlib.sha256(snippets.read_bytes()).hexdigest()
        else:
            result["corpus"] = "CredData"
    print(json.dumps(result, indent=2))
    return int(any("error" in item or ("coverage" in item and item["coverage"]["status"] != "complete")
                   for item in result.values() if isinstance(item, dict)))


if __name__ == "__main__":
    raise SystemExit(main())
