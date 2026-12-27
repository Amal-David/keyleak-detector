# Local secret detection benchmarks

Use the reserve set to judge generalization and the public comparisons to see the tradeoff between finding more credentials and reviewing more alerts. Document-level hits can hide partial matches.

**Scope.** This is a development run on macOS ARM64 with Python 3.12.9. The unreleased KeyLeak build still reports version 0.9.1. Use the code and weights from the same Git revision as this report. No scanner used live credential validation. Only aggregate results are included here.

## Complete credential matches

[Paired results](boundaries.json) compare [fa6f731](https://github.com/Amal-David/keyleak-detector/commit/fa6f731e493fbbc8d9467f525cdd25296a52824d) with this revision. The table uses the built-in rules plus `--context-model`. Exact hits start and end at the labelled boundaries. A wider finding also counts as complete if it contains the whole value. A partial finding covers only part of it. A control counts once if it triggers any alert.

| Synthetic set | Exact before | Exact now | Partial before → now | Control alerts before → now |
| --- | ---: | ---: | ---: | ---: |
| Reserve | 382/480 | 410/480 | 4 → 5 | 32 → 32 of 720 |
| Validation | 426/648 | 532/648 | 0 → 0 | 87 → 21 of 756 |
| Prior holdout | 239/576 | 475/576 | 5 → 2 | 8 → 2 of 720 |
| Tamarillo | 303/497 | 336/497 | 0 → 0 | 5 → 5 of 137 |
| Weio | 18/28 | 18/28 | 10 → 10 | 0 → 0 of 24 |
| Assignments | 539/600 | 539/600 | 16 → 16 | 8 → 0 of 600 |
| Transfer | 249/504 | 316/504 | 12 → 12 | 33 → 21 of 720 |
| Context | 307/340 | 307/340 | 0 → 0 | 10 → 0 of 320 |

**What was held back.** Two independent evaluators generated and sealed the reserve and validation records without seeing candidate code or predictions. The first candidate scored 462 exact hits and 82 control alerts on validation. Those results informed the next round, so the final validation numbers measure development progress. The reserve set was opened after the second candidate was fixed. It scored 410 exact hits and 32 control alerts. A final review fixed the focused model's language handling and an edge case in bearer padding. The broad model's reserve totals stayed the same. It still missed 63 targets completely.

**What the totals mean.** Across these eight sets, exact hits increased from 2,463 to 2,933 of 3,673 and control alerts fell from 183 to 81 of 3,997. Each target gets one vote. The sets reuse templates, and most informed development. These sums describe regression coverage, not an estimate for unseen production code. The context suite excludes 30 ambiguous records.

In all four modes, no previously exact or complete target was lost, no quiet control began alerting and no positive document acquired a new unrelated finding. Those checks pair each target by position and compare disjoint findings separately. They can miss a changed severity or a second match overlapping the same target.

The 1,200 reserve and 1,404 validation texts and their labelled values had no exact matches among 4,055 distinct texts and 2,347 labelled values in the two eGemma training inputs. Shared templates remain possible. The scanner still uses the same 26,562 bytes of weights. Changes affect which values are scored, how their surrounding syntax is represented, and the decision margin for strongly bound values.

### Synthetic robustness benchmark

[Results by family](robustness.json) · [Upstream benchmark](https://github.com/umashankarak/secret-scanner-obfuscation-benchmark/tree/15eb47c4c7b3b359a3ae28436569160137948d85) · [Scorer](../../scripts/benchmark_robustness.py)

| Files with a finding | Rules, both revisions | Rules + model before | Rules + model now |
| --- | ---: | ---: | ---: |
| At the primary expected line | 2,926 | 6,301 | 6,923 |
| At any labelled line | 3,046 | 6,937 | 7,633 |
| At every labelled line | 2,597 | 6,121 | 6,743 |
| Anywhere in the file | 3,046 | 6,943 | 7,639 |

All 14,040 files are positive, including the 810 in the group called `control`. The scorer reads UTF-8 members in memory and checks finding start lines. The manifest is never sent to the scanner. An alert can point to a different string on that line. These counts cannot establish recovery of an encoded value, precision, or the number of individual regressions.

The 622 net additional primary-line hits came from character formatting (228), encoding (223) and multiple encodings (171). Composition stayed at 0 of 540 and splitting at 84 of 1,350.

### Earlier experiments

[The previous comparison](https://github.com/Amal-David/keyleak-detector/blob/7653bd020b29330909508845d764330fbaafdd35/docs/benchmarks/README.md) covers punctuation and padding in quoted assignments and the rejected retraining, calibration and model combination experiments.

## Release and log coverage

[Coverage results](coverage.json) · [Offline fixture generator](../../scripts/benchmark_coverage.py)

| Rules-only test | fa6f731 | Current |
| --- | ---: | ---: |
| Exact bearer credential spans | 96/720 | 720/720 |
| Complete bearer replacements in redacted text | 96/720 | 720/720 |
| Benign bearer controls flagged | 0/57 | 0/57 |
| ZIP paths with the correct alert | 18/18 | 18/18 |
| Plain, color-wrapped and color-split log records | 23/23 each | 23/23 each |

The bearer cases use 16 seeded draws, 15 shapes and three wrappers. They test punctuation and padding that could leave a suffix outside the matched range. The 57 controls include file paths, references and public identifiers. A token that resembles a path can still be missed. The ZIP repeats one synthetic token in 18 places. The log test checks detector identity and line number.

## Independent document tests

Each cell gives **positive documents flagged / benign documents flagged**. One finding anywhere counts once, even if it covers the wrong value. The reports link to the actual counts, precision, recall, F1 and scanner versions. All tools received identical UTF-8 text under numbered `.txt` names to avoid hints from directory labels. This measures detection on selected content and excludes file discovery.

| Scanner | [Tamarillo](tamarillo.json) 166 positive, 137 benign | [Weio](weio.json) 28 positive, 24 benign | [Secret Scan Corpus](javad.json) 40 positive, 60 benign |
| --- | ---: | ---: | ---: |
| KeyLeak rules | 117 / 2 | 18 / 0 | 25 / 0 |
| Rules + context model | 134 / 5 | 28 / 0 | 33 / 3 |
| Rules + formats | 119 / 2 | 18 / 0 | 29 / 0 |
| Rules + formats + focused model | 136 / 2 | 18 / 0 | 32 / 1 |
| Gitleaks | 110 / 0 | 5 / 0 | 15 / 4 |
| CredSweeper | 112 / 0 | 0 / 0 | 32 / 1 |

- [Tamarillo](https://huggingface.co/datasets/Tamarillo/agent-pii-secrets-2026/tree/6aff3d2484475f14b6cbb633308b083153d1a5e4) (Apache-2.0). From the 467-document Phi-4 test split, include the 166 documents containing password, API key, auth token, database URI or private key labels and the 137 hard negatives. Exclude 164 documents labelled solely for personal information. With both options KeyLeak flagged 24 more positive documents than CredSweeper and two more negatives. It matched 348 of 497 spans exactly and fully covered another 23. Only 91 of 166 positive documents had every labelled credential fully covered. This dataset informed the current changes.
- [Weio](https://huggingface.co/datasets/weio-ops/pii-and-secret-redaction-eval-100/tree/2a57ba9ade2ca39ae137fc40d6e488bd1d8f511e) (MIT, free shard). Include API key, bearer token, PEM private key and benign rows. The model alone with built-in rules flagged all positive documents but covered only 18 values exactly. The other ten labels include the bearer scheme and separator. The scanner captured every credential byte in those ten cases and the original labels still score them as partial.
- [Secret Scan Corpus](https://huggingface.co/datasets/Javad787/secret-scan-corpus/tree/ed69c519c900c7d3c8991640da16587961d25847) (MIT). Use the root manifest's 100 file labels. Every synthetic credential deliberately contains a fake marker. KeyLeak with both options tied CredSweeper at 32 hits and one false alarm. The broad classifier gained one positive at the cost of two additional false alarms.

## Generated text and lookalikes

[Machine-readable results](egemma-generated.json) · [Dataset revision](https://huggingface.co/datasets/nekomimi-llc/egemma-pii-secrets-synthetic/tree/46103d2b35a1c67c0216becc3307e12009778eb3/generated)

The two input files contain 4,000 generated snippets. Keeping the first occurrence of each exact text left 3,851 files with 2,144 positive and 6,146 negative lines. With the context model, KeyLeak found 955 more positive lines than the rules alone. Its false alarm rate was 13/6,146 (0.21%).

| Scanner | Hits | Misses | False alarms | Precision | Recall | F1 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| KeyLeak rules | 276 | 1868 | 0 | 100.0% | 12.9% | 22.8% |
| Rules + context model | 1231 | 913 | 13 | 99.0% | 57.4% | 72.7% |
| Rules + formats | 325 | 1819 | 5 | 98.5% | 15.2% | 26.3% |
| Rules + formats + focused model | 448 | 1696 | 11 | 97.6% | 20.9% | 34.4% |
| Gitleaks | 778 | 1366 | 24 | 97.0% | 36.3% | 52.8% |
| CredSweeper | 543 | 1601 | 437 | 55.4% | 25.3% | 34.8% |

## Code, logs and conversations

[Machine-readable results](egemma-context.json) · [Context split](https://huggingface.co/datasets/nekomimi-llc/egemma-pii-secrets-synthetic/tree/46103d2b35a1c67c0216becc3307e12009778eb3/secrets_in_context)

219 synthetic snippets contributed 144 positive and 308 negative lines. These examples include credentials that have no recognizable provider prefix. The training data comes from the same project. Scores on this split informed development.

| Scanner | Hits | Misses | False alarms | Precision | Recall | F1 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| KeyLeak rules | 17 | 127 | 2 | 89.5% | 11.8% | 20.9% |
| Rules + context model | 67 | 77 | 2 | 97.1% | 46.5% | 62.9% |
| Rules + formats | 24 | 120 | 2 | 92.3% | 16.7% | 28.2% |
| Rules + formats + focused model | 46 | 98 | 2 | 95.8% | 31.9% | 47.9% |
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

## How the eGemma and PSTU line scores work

- Each tool scans the same numbered UTF-8 text files. Each nonblank line counts once. The label is positive when a credential starts on that line. Multiple findings on one line count once. A hit can be the wrong substring on the right line. Full-byte coverage and credential validity are outside this measurement.
- KeyLeak runs `local --launch-profile launch-gate` with the global `--offline` flag. All four modes completed every staged file. The peer tools apply their own defaults for file selection and do not expose equivalent per-file coverage here.
- Gitleaks 8.30.1 runs in directory mode. CredSweeper 1.5.9 uses the medium ML threshold with API validation disabled. The runner captures output in memory, including CredSweeper's unredacted JSON. Run it only on approved synthetic or obfuscated data.
- With both KeyLeak flags, Redact Secret 0.1.0b15 handles named formats and the classifier focuses on passwords, phrases and short codes. The extra can help on a different distribution of credentials. It reduced recall here compared with the broad classifier.
- Precision is hits divided by all predicted positives. Recall is hits divided by labelled positives. F1 is their harmonic mean. Unlabelled predictions are reported separately. The JSON includes input SHA-256 hashes, counts, model identity and coverage.
- These datasets are synthetic and have been used during development. The results do not estimate the fraction of real incidents prevented. No results from internal-only qualification runs are included.

## Live pipe measurements

[Baseline timings](stream-baseline.json) · [Current timings](stream.json) · [Benchmark script](../../scripts/benchmark_guard.py)

Each of five fresh processes per mode read 1,001 synthetic lines. The producer wrote one provider token, flushed, and waited for KeyLeak to emit the correct alert **before closing stdin**. It then sent 1,000 more lines, including a password and a second provider token. The harness checked positions, the gate exit, output redaction and complete coverage on every run.

| Configuration | Alerts per run | Median first alert including startup | Median subsequent lines/second |
| --- | ---: | ---: | ---: |
| fa6f731 rules | 2 | 157.64 ms | 36,287.9 |
| Current rules | 2 | 138.28 ms | 32,145.6 |
| fa6f731 rules + context model | 3 | 199.67 ms | 22,266.1 |
| Current rules + context model | 3 | 126.66 ms | 26,139.7 |

The baseline ran first on the same host. Model throughput rose 17% while rules-only throughput fell 11%. The rules-only timing ranges overlap. These short runs include startup and pipe overhead and are sensitive to host load. They do not establish a general speedup.

## Replay the boundary and coverage tests

Use Python 3.12 with the formats extra installed. The commands copy the same benchmark scripts into a temporary baseline checkout. They run offline on built-in cases. For a standard installation, omit `--provider-formats` from both invocations.

```bash
set -eu
before="$(mktemp -d)"
git archive fa6f731e493fbbc8d9467f525cdd25296a52824d | tar -x -C "$before"
cp -R scripts/benchmark_cases scripts/benchmark_context.py scripts/benchmark_coverage.py "$before/scripts/"
for suite in context transfer assignments holdout validation reserve; do
  python "$before/scripts/benchmark_context.py" --suite "$suite" --provider-formats > "$before/$suite.json"
  python scripts/benchmark_context.py --suite "$suite" --provider-formats --baseline "$before/$suite.json"
done
python "$before/scripts/benchmark_coverage.py"
python scripts/benchmark_coverage.py
```

The paired command exits 2 on a lost exact match, a lost complete target, a new control alert or a new unrelated span in a positive record. Both runs must use the same scorer SHA-256, input fingerprint, modes and provider version. The runner checks group totals against outcomes. Positional hashes compare unrelated findings without recording credential values. The local `outcomes` field records E for exact, C for wider complete, P for partial, M for missed, A for an alert and Q for quiet. The published summary omits the per-record data.

### Download and score the independent datasets

These commands download only pinned synthetic fixtures. Keep the `before` variable from the preceding block. For peer comparisons put Gitleaks 8.30.1 and CredSweeper 1.5.9 on PATH. The last command for each dataset runs all scanners on numbered text files. The robustness scorer verifies the archive digest before opening it.

```bash
data="$(mktemp -d)"
curl -fsSL 'https://huggingface.co/datasets/Tamarillo/agent-pii-secrets-2026/resolve/6aff3d2484475f14b6cbb633308b083153d1a5e4/data/phi4_ood_test.jsonl' -o "$data/tamarillo.jsonl"
curl -fsSL 'https://huggingface.co/datasets/weio-ops/pii-and-secret-redaction-eval-100/resolve/2a57ba9ade2ca39ae137fc40d6e488bd1d8f511e/pii-and-secret-redaction-eval-100.jsonl' -o "$data/weio.jsonl"
for suite in tamarillo weio; do
  python "$before/scripts/benchmark_context.py" --suite "$suite" --input "$data/$suite.jsonl" --provider-formats > "$before/$suite.json"
  python scripts/benchmark_context.py --suite "$suite" --input "$data/$suite.jsonl" --provider-formats --baseline "$before/$suite.json"
  python scripts/benchmark_secrets.py "--$suite" "$data/$suite.jsonl" --provider-formats --context-model
done
hf download Javad787/secret-scan-corpus --repo-type dataset --revision ed69c519c900c7d3c8991640da16587961d25847 --local-dir "$data/javad"
python scripts/benchmark_secrets.py --javad "$data/javad/manifest.json" --provider-formats --context-model
curl -fsSL 'https://raw.githubusercontent.com/umashankarak/secret-scanner-obfuscation-benchmark/15eb47c4c7b3b359a3ae28436569160137948d85/corpus/corpus.zip' -o "$data/robust.zip"
python scripts/benchmark_robustness.py "$data/robust.zip" --source "$before"
python scripts/benchmark_robustness.py "$data/robust.zip"
```

The Javad download uses the Hugging Face `hf` CLI. Only the 100 files listed in the root manifest are used. The adapter verifies the manifest and an ordered digest of the member hashes.

The optional [local experiment board](../../scripts/experiment_board.py) coordinates separate processes through SQLite. Posts contain free text and stay on the machine. Use only synthetic experiment names and aggregate observations. The board does not scan or sanitize messages. Keep the database outside version control.

```bash
board="$(mktemp -d)/board.sqlite3"
python scripts/experiment_board.py --db "$board" post evaluator all "Frozen input digest verified"
python scripts/experiment_board.py --db "$board" read model --after 0
```

A channel reader receives that channel and broadcasts to `all`. Save the last message ID and pass it to `--after` to resume.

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
