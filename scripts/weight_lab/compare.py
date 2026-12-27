"""Compare local, frozen models on synthetic UTF-8 records. Input text stays in memory."""

import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path

from keyleak.context_model import _eligible_literal, role_candidates
from keyleak.detectors import CONTEXT_CREDENTIAL, detectors_for_categories
from keyleak.local_scanner import _is_placeholder, scan_text
from keyleak.redaction import new_run_salt
from scripts.benchmark_context import (
    Record,
    byte_span,
    fingerprint,
    measure,
    transitions,
)

from .program import Program, compile_weights
from .tagger import graph, arc_scores, decode

HERE = Path(__file__).resolve().parent
DIGESTS = {
    "selection": "6630a60ddfed8625348ffb7c51fbacfbd3a4f7a53736d0e6e4b76b836221fa5a",
    "unseen": "f483d8e530c6a68493ea2218b741dcdad129e9f1920953060fc03f840b87d528",
    "workflows": "042be1734d87045c116dd7b01de32965fa1f1379a2c74cc2ad8a3ef8c85b0648",
}


def prepare(items):
    salt = new_run_salt()
    detectors = detectors_for_categories(("logs", "text"), ("leak",)) + [
        CONTEXT_CREDENTIAL
    ]
    records = []
    for item in items:
        text = item.text
        native = set()
        prior = set()
        for f in scan_text(
            text,
            "stdin",
            detectors,
            run_salt=salt,
            byte_offset_base=0,
            byte_offset_width=1,
        ):
            a = f.evidence.byte_offset
            b = a + f.evidence.byte_length
            (prior if f.detector_id == CONTEXT_CREDENTIAL.canonical_id else native).add(
                (a, b)
            )
        pool = {}
        for match in role_candidates(text):
            a, b = match.span()
            if _is_placeholder(match[0], 4) or any(a < y and x < b for x, y in native):
                continue
            pool[a, b] = _eligible_literal(text, match, False)
        records.append((native, prior, pool))
    return records


def add_spans(existing, proposed):
    # The caller protects native spans in every mode and v4 leads in add-on modes.
    result = existing.copy()
    for (a, b), _ in sorted(proposed, key=lambda pair: -pair[1]):
        if not any(x < b and a < y for x, y in result):
            result.add((a, b))
    return result


def evaluate(items, include_neural):
    weights = json.loads((HERE / "program.json").read_text(encoding="utf-8"))
    if weights != compile_weights():
        raise ValueError("Generated program and integer weights differ")
    program = Program(weights)
    tag = {
        int(k): v
        for k, v in json.loads(
            (HERE / "tagger.json").read_text(encoding="utf-8")
        ).items()
    }
    data = prepare(items)
    predictions = {"v4": [], "program": [], "tagger": [], "agreed": []}
    neural = {}
    if include_neural:
        from .neural import score

        neural = score(items, data, program)
        predictions.update({k: [] for k in (*neural, "vote")})
    offset = 0
    for row, (native, prior, pool) in zip(items, data, strict=True):
        text = row.text
        baseline = native | prior
        predictions["v4"].append(baseline)
        arcs = graph(text, native)
        scores_by_arc = arc_scores(arcs, tag)
        tagged = {
            penalty: {arcs[i][:2] for i in decode(scores_by_arc, penalty)}
            for penalty in (12, 35)
        }
        predictions["tagger"].append(add_spans(native, [(p, 1) for p in tagged[12]]))
        written = {p: program(text, *p) for p in pool}
        predictions["program"].append(
            add_spans(native, [(p, s) for p, s in written.items() if s >= 4])
        )
        predictions["agreed"].append(
            add_spans(
                baseline,
                [
                    (p, 1)
                    for p in pool
                    if pool[p] and written[p] >= 4 and p in tagged[35]
                ],
            )
        )
        if include_neural:
            for name, scores in neural.items():
                predictions[name].append(
                    add_spans(
                        native,
                        [
                            (p, scores[i])
                            for i, p in enumerate(pool, offset)
                            if scores[i] >= 1.5
                        ],
                    )
                )
            proposals = []
            for i, p in enumerate(pool, offset):
                votes = (
                    neural["cnn"][i] >= 1.5,
                    p in tagged[12],
                    written[p] >= 4,
                    neural["distilled"][i] >= 1.5,
                )
                if pool[p] and sum(votes) >= 3:
                    proposals.append((p, 1))
            predictions["vote"].append(add_spans(baseline, proposals))
            offset += len(pool)
    results = {}
    for name, records in predictions.items():
        totals = Counter()
        outcomes = []
        for row, spans in zip(items, records, strict=True):
            totals.update(
                measure(
                    row, {byte_span(row.text, a, b - a) for a, b in spans}, outcomes
                )
            )
        if name == "v4":
            original = outcomes
        results[name] = {"all": totals, "paired": transitions(original, outcomes)}
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("suite", choices=DIGESTS)
    parser.add_argument(
        "--neural",
        action="store_true",
        help="Include the optional offline PyTorch comparisons",
    )
    args = parser.parse_args()
    if args.suite == "selection":
        from .selection import generate
    elif args.suite == "unseen":
        from .unseen import generate
    else:
        from .workflows import generate
    items = list(generate(Record))
    digest = fingerprint(items)
    if digest != DIGESTS[args.suite]:
        raise ValueError("Synthetic input mismatch")
    files = [
        HERE / "program.py",
        HERE / "tagger.py",
        HERE / "compare.py",
        HERE / "program.json",
        HERE / "tagger.json",
    ]
    if args.neural:
        files.extend(
            HERE / n
            for n in ("neural.py", "cnn.json", "supervised.json", "distilled.json")
        )
    paths = HERE.parents[1] / "keyleak"
    files.extend(
        paths / n
        for n in (
            "context_model.json",
            "context_model.py",
            "local_scanner.py",
            "detectors.py",
        )
    )
    result = {
        "suite": args.suite,
        "sha256": digest,
        "records": len(items),
        "artifacts": {f.name: sha256(f.read_bytes()).hexdigest() for f in files},
        "models": evaluate(items, args.neural),
    }
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
