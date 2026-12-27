"""Development-only experiment with local count calibration and syntax-specific estimates."""

import json
import re
from collections import Counter, defaultdict
from hashlib import sha256

from scripts.benchmark_context import Record, byte_span, fingerprint
from .compare import DIGESTS, HERE, prepare
from .program import Program, compile_weights
from .selection import generate
from .tagger import arc_scores, decode, graph


def family(text):
    if re.search(r"(?i)\b(?:debug|warn|error|info|trace|stdout|stderr)\b", text):
        return "log"
    if re.search(r"""[={};]|^[\w.-]+:\s""", text, re.M):
        return "structured"
    return "prose"


def main():
    items = list(generate(Record))
    if fingerprint(items) != DIGESTS["selection"]:
        raise ValueError("Development input changed")
    program = Program(compile_weights())
    tag = {int(k): v for k, v in json.loads((HERE / "tagger.json").read_text()).items()}
    # Store counts only. Group whole scenarios to avoid learning from a
    # near-identical template in the same family during evaluation.
    counts = Counter()
    for row, (native, _, pool) in zip(items, prepare(items), strict=True):
        text = row.text
        bucket = family(text)
        fold = sha256(row.scenario.encode()).digest()[0] % 5
        arcs = graph(text, native)
        tagged = {arcs[i][:2] for i in decode(arc_scores(arcs, tag), 12)}
        for a, b in pool:
            positive = byte_span(text, a, b - a) in row.targets
            score = program(text, a, b)
            band = "low" if score < 0 else "high" if score >= 4 else "middle"
            counts[fold, bucket, band, (a, b) in tagged, positive] += 1

    errors = defaultdict(float)
    for test in range(5):
        trained = defaultdict(Counter)
        for (fold, bucket, band, hit, label), n in counts.items():
            if fold != test:
                for key in ("prior", (band, hit), (bucket, band, hit)):
                    trained[key][label] += n
        for (fold, bucket, band, hit, label), n in counts.items():
            if fold != test:
                continue
            # Shrink sparse specialist cells toward the pooled estimate.
            parent = 0.5
            for method, key, strength in (
                ("constant", "prior", 2),
                ("pooled", (band, hit), 2),
                ("specialist", (bucket, band, hit), 20),
            ):
                cell = trained[key]
                parent = (cell[True] + strength * parent) / (cell.total() + strength)
                errors[method] += n * (parent - label) ** 2
    print(
        json.dumps(
            {
                "candidates": counts.total(),
                "exact": sum(n for key, n in counts.items() if key[-1]),
                "scenarios": len({row.scenario for row in items}),
                "brier": {
                    key: round(score / counts.total(), 6)
                    for key, score in errors.items()
                },
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
