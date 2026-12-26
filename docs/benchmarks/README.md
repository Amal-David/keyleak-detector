# Local secret detection benchmarks

The broad context model found the most labelled lines on all three synthetic text sets. It also flagged more benign lines than the built-in rules on the largest set. Use these numbers to choose a starting configuration, then measure the cost of reviewing alerts on your own approved data.

**Scope.** This is a development run on macOS ARM64 with Python 3.12.9. The unreleased KeyLeak build still reports version 0.9.1. Use the code and weights from the same Git revision as this report. No scanner used live credential validation. Only aggregate results are included here.

## Generated text and lookalikes

[Machine-readable results](egemma-generated.json) · [Dataset revision](https://huggingface.co/datasets/nekomimi-llc/egemma-pii-secrets-synthetic/tree/46103d2b35a1c67c0216becc3307e12009778eb3/generated)

The two input files contain 4,000 generated snippets. Keeping the first occurrence of each exact text left 3,851 files with 2,144 positive and 6,146 negative lines. With the context model, KeyLeak found 911 more positive lines than the rules alone. Its false alarm rate was 18/6,146 (0.29%).

| Scanner | Hits | Misses | False alarms | Precision | Recall | F1 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| KeyLeak rules | 276 | 1868 | 0 | 100.0% | 12.9% | 22.8% |
| Rules + context model | 1187 | 957 | 18 | 98.5% | 55.4% | 70.9% |
| Rules + formats | 325 | 1819 | 5 | 98.5% | 15.2% | 26.3% |
| Rules + formats + focused model | 447 | 1697 | 11 | 97.6% | 20.8% | 34.4% |
| Gitleaks | 778 | 1366 | 24 | 97.0% | 36.3% | 52.8% |
| CredSweeper | 543 | 1601 | 437 | 55.4% | 25.3% | 34.8% |

## Code, logs and conversations

[Machine-readable results](egemma-context.json) · [Context split](https://huggingface.co/datasets/nekomimi-llc/egemma-pii-secrets-synthetic/tree/46103d2b35a1c67c0216becc3307e12009778eb3/secrets_in_context)

219 synthetic snippets contributed 144 positive and 308 negative lines. These examples include credentials that have no recognizable provider prefix. The training data comes from the same project. Scores on this split informed development.

| Scanner | Hits | Misses | False alarms | Precision | Recall | F1 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| KeyLeak rules | 17 | 127 | 2 | 89.5% | 11.8% | 20.9% |
| Rules + context model | 66 | 78 | 3 | 95.7% | 45.8% | 62.0% |
| Rules + formats | 24 | 120 | 2 | 92.3% | 16.7% | 28.2% |
| Rules + formats + focused model | 45 | 99 | 2 | 95.7% | 31.3% | 47.1% |
| Gitleaks | 13 | 131 | 2 | 86.7% | 9.0% | 16.4% |
| CredSweeper | 23 | 121 | 1 | 95.8% | 16.0% | 27.4% |

## PSTU credentials

[Machine-readable results](pstu.json) · [PSTU synthetic dataset](https://huggingface.co/datasets/Hodfa71/pstu-synthetic-secrets/tree/1cca552818e00ea1e60d9cab84f5337d9e88f30b)

Only the 56 rows marked `credential` were included. The scorer used each row's `secret` text and the first location of `secret_value`. Instructions and decoys were excluded. This is a secondary use of a memorization dataset. Its seven negative lines are too few for a useful false-alarm estimate. A dash means the tool made no predictions and precision is undefined.

| Scanner | Hits | Misses | False alarms | Precision | Recall | F1 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| KeyLeak rules | 3 | 53 | 0 | 100.0% | 5.4% | 10.2% |
| Rules + context model | 32 | 24 | 0 | 100.0% | 57.1% | 72.7% |
| Rules + formats | 3 | 53 | 0 | 100.0% | 5.4% | 10.2% |
| Rules + formats + focused model | 27 | 29 | 0 | 100.0% | 48.2% | 65.1% |
| Gitleaks | 6 | 50 | 0 | 100.0% | 10.7% | 19.4% |
| CredSweeper | 0 | 56 | 0 | — | 0.0% | 0.0% |

## How scoring works

- Each tool scans the same numbered UTF-8 text files. Each nonblank line counts once. The label is positive when a credential starts on that line. Multiple findings on one line count once. A hit can be the wrong substring on the right line. Full-byte coverage and credential validity are outside this measurement.
- KeyLeak runs `local --launch-profile launch-gate` with the global `--offline` flag. All four modes completed every staged file. The peer tools apply their own defaults for file selection and do not expose equivalent per-file coverage here.
- Gitleaks 8.30.1 runs in directory mode. CredSweeper 1.5.9 uses the medium ML threshold with API validation disabled. The runner captures output in memory, including CredSweeper's unredacted JSON. Run it only on approved synthetic or obfuscated data.
- With both KeyLeak flags, Redact Secret 0.1.0b15 handles named formats and the classifier focuses on passwords, phrases and short codes. The extra can help on a different distribution of credentials. It reduced recall here compared with the broad classifier.
- Precision is hits divided by all predicted positives. Recall is hits divided by labelled positives. F1 is their harmonic mean. Unlabelled predictions are reported separately. The JSON includes input SHA-256 hashes, counts, model identity and coverage.
- These datasets are synthetic and have been used during development. The results do not estimate the fraction of real incidents prevented. No results from internal-only qualification runs are included.

## Live pipe measurements

[Individual timings](stream.json) · [Benchmark script](../../scripts/benchmark_guard.py)

Each of five fresh processes per mode read 1,001 synthetic lines. The producer wrote one provider token, flushed, and waited for KeyLeak to emit the correct alert **before closing stdin**. It then sent 1,000 more lines, including a password and a second provider token. The harness checked positions, the gate exit, output redaction and complete coverage on every run.

| Configuration | Alerts per run | Median first alert including startup | Median subsequent lines/second |
| --- | ---: | ---: | ---: |
| Rules | 2 | 901.68 ms | 1463.5 |
| Rules + context model | 3 | 1032.48 ms | 1486.4 |

These figures include local process and pipe overhead. Host load varied substantially. The throughput ranges overlap, so this run cannot establish a speed advantage for either mode.

## Reproduce from a checkout

Install KeyLeak in a Python 3.12 environment with `python -m pip install '.[formats]'`. Put Gitleaks 8.30.1 and CredSweeper 1.5.9 on PATH. CredSweeper can use a separate environment. The comparison harness uses `/dev/stdout` and the live pipe test uses POSIX pipe selection. The following commands download only public synthetic benchmark inputs.

```bash
set -eu
data="$(mktemp -d)"
base=https://huggingface.co/datasets/nekomimi-llc/egemma-pii-secrets-synthetic/resolve/46103d2b35a1c67c0216becc3307e12009778eb3
curl -fsSL "$base/secrets_in_context/test.jsonl" -o "$data/context.jsonl"
curl -fsSL "$base/generated/secrets_in_sentences.jsonl" -o "$data/positive.jsonl"
curl -fsSL "$base/generated/lookalikes.jsonl" -o "$data/negative.jsonl"
curl -fsSL https://huggingface.co/datasets/Hodfa71/pstu-synthetic-secrets/resolve/1cca552818e00ea1e60d9cab84f5337d9e88f30b/secrets_train.jsonl -o "$data/pstu.jsonl"
python - "$data" <<'PY'
import json, sys
from pathlib import Path
root = Path(sys.argv[1])
seen = set()
with (root / "generated.jsonl").open("w", encoding="utf-8") as dest:
    for name in ("positive.jsonl", "negative.jsonl"):
        for line in (root / name).read_text(encoding="utf-8").splitlines():
            text = json.loads(line)["text"]
            if text not in seen:
                seen.add(text)
                dest.write(line + "\n")
PY
for corpus in context generated; do
  python scripts/benchmark_secrets.py --egemma "$data/$corpus.jsonl" --context-model --provider-formats > "$data/$corpus.json"
done
python scripts/benchmark_secrets.py --pstu "$data/pstu.jsonl" --context-model --provider-formats > "$data/pstu.json"
python scripts/benchmark_guard.py > "$data/stream.json"
```

Compare the input hashes in your output with the linked JSON before interpreting differences. The runner exits nonzero if any requested tool fails or KeyLeak reports incomplete coverage.

## Rebuild the model

Inference uses only the Python standard library. Training is separate. Use a disposable checkout because training overwrites the bundled weights. In a Python 3.12 environment with KeyLeak's dependencies and scikit-learn 1.10.0, keep the `data` and `base` variables from above and run

```bash
cp "$data/context.jsonl" "$data/test.jsonl"
for split in secrets_in_context llm_lookalikes; do
  curl -fsSL "$base/$split/train.jsonl" -o "$data/$split.jsonl"
done
python scripts/train_context_model.py "$data"
```

The trainer checks all three input digests and drops training rows that share a labelled secret with the context test split. It checks its exported tree traversal against scikit-learn before writing. The reference weights are 26,562 bytes with SHA-256 `dc58f3fd124094e33eae06fae846705eec1e0f6b93c5b9185b14d72b087157f9`.
