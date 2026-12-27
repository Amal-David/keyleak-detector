"""Replay the v4 and hybrid comparison on frozen synthetic inputs."""

from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path

from keyleak.detectors import CONTEXT_CREDENTIAL, detectors_for_categories
from keyleak.local_scanner import scan_text
from keyleak.redaction import new_run_salt
from scripts.benchmark_context import Record, byte_span, fingerprint, measure, transitions

from . import operations, projects


SUITES = {
    "projects": (projects.generate, "3d0e0de6aa2eb5bab1517774164cba9e53e5b23fdb4b87677c9c4efcaa009266"),
    "operations": (operations.generate, "95f75d1de6772b7c370217f599d3dca7d4505551b7f904292b087ba2cb37cd5c"),
}


def compare(items):
    detectors = detectors_for_categories(("logs", "text"), ("leak",)) + [CONTEXT_CREDENTIAL]
    salt = new_run_salt()
    totals = {"v4": Counter(), "hybrid": Counter()}
    groups = {name: defaultdict(Counter) for name in totals}
    paired = Counter()
    native_count = 0
    for item in items:
        for name in totals:
            findings = scan_text(item.text, "stdin", detectors, run_salt=salt,
                                 byte_offset_base=0, hybrid=name == "hybrid")
            spans, rules = set(), []
            for finding in findings:
                evidence = finding.evidence
                span = byte_span(item.text, evidence.byte_offset, evidence.byte_length)
                spans.add(span)
                if finding.detector_id != CONTEXT_CREDENTIAL.canonical_id:
                    rules.append((finding.detector_id, span))
            outcomes, extra = [], []
            counts = measure(item, spans, outcomes, extra)
            totals[name].update(counts)
            groups[name][item.scenario].update(counts)
            if name == "v4":
                native_count += len(rules)
                baseline, original, native = outcomes, set(extra), rules
            else:
                if native != rules:
                    raise ValueError("Native findings changed")
                paired.update(transitions(baseline, outcomes))
                current = set(extra)
                paired.update(new_extra_spans=len(current - original),
                              cleared_extra_spans=len(original - current))
    return {
        "native_findings": native_count, "paired": paired,
        **{name: {"all": totals[name], "groups": groups[name]} for name in totals},
    }


def main():
    root = Path(__file__).resolve().parents[2]
    sources = ["keyleak/" + name for name in (
        "context_model.py", "context_model.json", "hybrid_model.py", "local_scanner.py", "detectors.py"
    )]
    sources.extend(("scripts/benchmark_context.py", "scripts/weight_lab/hybrid.py"))
    report = {"sources": {path: sha256((root / path).read_bytes()).hexdigest() for path in sources}}
    for suite, (generate, digest) in SUITES.items():
        items = list(generate(Record))
        if fingerprint(items) != digest:
            raise ValueError("Synthetic input mismatch")
        report[suite] = {"records": len(items), "sha256": digest, **compare(items)}
    print(json.dumps(report, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
