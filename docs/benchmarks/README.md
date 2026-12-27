# Local secret detection benchmarks

The context model improved exact matches on an independent synthetic holdout. Two public span tests showed no change. For release checks, compare exact spans, document alerts and the cost of reviewing false alarms separately.

**Scope.** This is a development run on macOS ARM64 with Python 3.12.9. The unreleased KeyLeak build still reports version 0.9.1. Use the code and weights from the same Git revision as this report. No scanner used live credential validation. Only aggregate results are included here.

## Complete credential matches

The scanner now recognizes more ways to assign a credential, including typed fields, dictionary writes, setters, unquoted configuration and XML. It also recognizes password labels in eight additional languages. The model scores the value using the same field syntax it saw during training and reports the original location. The 26,562-byte weights are unchanged.

The [paired results](boundaries.json) compare [7653bd0](https://github.com/Amal-David/keyleak-detector/commit/7653bd020b29330909508845d764330fbaafdd35) with this revision. The table uses the built-in rules plus `--context-model`. Each exact hit starts and ends at the labelled boundaries. A wider finding counts as complete only if it contains the whole value. A partial finding covers only part of it. Each control counts once if it produces an alert.

| Synthetic set | Exact before | Exact now | Partial before → now | Control alerts before → now |
| --- | ---: | ---: | ---: | ---: |
| Independent holdout | 203/576 | 239/576 | 5 → 5 | 8 → 8 of 720 |
| Tamarillo | 303/497 | 303/497 | 0 → 0 | 5 → 5 of 137 |
| Weio | 18/28 | 18/28 | 10 → 10 | 0 → 0 of 24 |
| Assignments | 396/600 | 539/600 | 18 → 16 | 8 → 8 of 600 |
| Transfer | 215/504 | 249/504 | 13 → 12 | 33 → 33 of 720 |
| Context | 291/340 | 307/340 | 0 → 0 | 10 → 10 of 320 |

The evaluator sealed 1,296 unique records without seeing candidate code or predictions. The first candidate tested on that set gained 36 exact hits. The final version also filters environment references in XML and localized labels and produced the same counts. It still missed 332 targets completely. The last three rows are development sets. The context set includes 30 ambiguous examples excluded from the totals above. Repeated templates limit generalization.

Across these six suites, no mode lost a previously exact or fully covered target or raised an alert on a previously quiet control. These are paired checks on the same records. The public suites showed no exact-match improvement. Input hashes, prior source hashes, counts for all four modes and per-mode changes are in the JSON. Once released, all these examples are regression data.

An exact-overlap check compared the new holdout, Tamarillo and Weio with 4,055 distinct source texts and 2,347 distinct labelled values from the two eGemma training inputs. No text or labelled value appeared in both. No Secret Scan Corpus file matched a training text either. That corpus lacks span labels. This check cannot rule out similar templates or overlap with other tools' training data.

### Synthetic robustness benchmark

[Results by family](robustness.json) · [Upstream benchmark](https://github.com/umashankarak/secret-scanner-obfuscation-benchmark/tree/15eb47c4c7b3b359a3ae28436569160137948d85) · [Scorer](../../scripts/benchmark_robustness.py)

| Files with a finding | Rules, both revisions | Rules + model before | Rules + model now |
| --- | ---: | ---: | ---: |
| At the primary expected line | 2,926 | 5,881 | 6,301 |
| At any labelled line | 3,046 | 6,432 | 6,937 |
| At every labelled line | 2,597 | 5,673 | 6,121 |
| Anywhere in the file | 3,046 | 6,438 | 6,943 |

All 14,040 files are positive, including the 810 in the group called `control`. The scorer reads UTF-8 members in memory and checks finding start lines. The manifest is never sent to the scanner. An alert can point to a different string on that line. These counts cannot establish recovery of an encoded value, precision, or the number of individual regressions.

The largest gaps were composition (0 of 540 primary lines), character formatting (9 of 1,080) and splitting (84 of 1,350). None improved in this run. The 420 net additional primary-line hits came from encoding (194), multiple encodings (222) and the positive control group (4).

### Earlier experiments

[The previous comparison](https://github.com/Amal-David/keyleak-detector/blob/7653bd020b29330909508845d764330fbaafdd35/docs/benchmarks/README.md) covers punctuation and padding in quoted assignments and the rejected retraining, calibration and model combination experiments.

## Release and log coverage

This historical comparison covers 8f893f8 and 7653bd0. The latest changes affect the optional context model.

[Coverage results](coverage.json) · [Offline fixture generator](../../scripts/benchmark_coverage.py)

| Rules-only test | Before | Now |
| --- | ---: | ---: |
| ZIP paths with a correctly attributed alert | 3/18 | 18/18 |
| Plain log records | 23/23 | 23/23 |
| Terminal color around a credential | 1/23 | 23/23 |
| Terminal color inserted after four characters | 0/23 | 23/23 |

The ZIP contains one synthetic token repeated in 18 locations and one ordinary file. Coverage changed from incomplete to complete on this fixture. The log test requires the expected detector on the correct line. These tests measure placement handling for known patterns. They say little about unknown credential formats.

## Independent document tests

Each cell gives **positive documents flagged / benign documents flagged**. One finding anywhere counts once, even if it covers the wrong value. The reports link to the actual counts, precision, recall, F1 and scanner versions. All tools received identical UTF-8 text under numbered `.txt` names to avoid hints from directory labels. This measures detection on selected content and excludes file discovery.

| Scanner | [Tamarillo](tamarillo.json) 166 positive, 137 benign | [Weio](weio.json) 28 positive, 24 benign | [Secret Scan Corpus](javad.json) 40 positive, 60 benign |
| --- | ---: | ---: | ---: |
| KeyLeak rules | 117 / 2 | 18 / 0 | 25 / 0 |
| Rules + context model | 117 / 5 | 28 / 0 | 33 / 4 |
| Rules + formats | 119 / 2 | 18 / 0 | 29 / 0 |
| Rules + formats + focused model | 119 / 2 | 18 / 0 | 32 / 1 |
| Gitleaks | 110 / 0 | 5 / 0 | 15 / 4 |
| CredSweeper | 112 / 0 | 0 / 0 | 32 / 1 |

- [Tamarillo](https://huggingface.co/datasets/Tamarillo/agent-pii-secrets-2026/tree/6aff3d2484475f14b6cbb633308b083153d1a5e4) (Apache-2.0). From the 467-document Phi-4 test split, include the 166 documents containing password, API key, auth token, database URI or private key labels and the 137 hard negatives. Exclude 164 documents labelled solely for personal information. With both options KeyLeak flagged seven more positive documents than CredSweeper and two more negatives. Its 317 exact hits cover 63.8% of the 497 credential spans. Another 23 findings covered the whole target plus surrounding text.
- [Weio](https://huggingface.co/datasets/weio-ops/pii-and-secret-redaction-eval-100/tree/2a57ba9ade2ca39ae137fc40d6e488bd1d8f511e) (MIT, free shard). Include API key, bearer token, PEM private key and benign rows. The model alone with built-in rules flagged all positive documents but covered only 18 values exactly. The other ten were partial.
- [Secret Scan Corpus](https://huggingface.co/datasets/Javad787/secret-scan-corpus/tree/ed69c519c900c7d3c8991640da16587961d25847) (MIT). Use the root manifest's 100 file labels. Every synthetic credential deliberately contains a fake marker. KeyLeak with both options tied CredSweeper at 32 hits and one false alarm. The broad classifier gained one positive at the cost of three additional false alarms.

## Generated text and lookalikes

[Machine-readable results](egemma-generated.json) · [Dataset revision](https://huggingface.co/datasets/nekomimi-llc/egemma-pii-secrets-synthetic/tree/46103d2b35a1c67c0216becc3307e12009778eb3/generated)

The two input files contain 4,000 generated snippets. Keeping the first occurrence of each exact text left 3,851 files with 2,144 positive and 6,146 negative lines. With the context model, KeyLeak found 932 more positive lines than the rules alone. Its false alarm rate was 18/6,146 (0.29%).

| Scanner | Hits | Misses | False alarms | Precision | Recall | F1 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| KeyLeak rules | 276 | 1868 | 0 | 100.0% | 12.9% | 22.8% |
| Rules + context model | 1208 | 936 | 18 | 98.5% | 56.3% | 71.7% |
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
| Rules + context model | 67 | 77 | 3 | 95.7% | 46.5% | 62.6% |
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

[Baseline timings](stream-baseline.json) · [7653bd0 timings](stream.json) · [Benchmark script](../../scripts/benchmark_guard.py)

These historical timings compare 8f893f8 with 7653bd0. They predate the new syntax checks.

Each of five fresh processes per mode read 1,001 synthetic lines. The producer wrote one provider token, flushed, and waited for KeyLeak to emit the correct alert **before closing stdin**. It then sent 1,000 more lines, including a password and a second provider token. The harness checked positions, the gate exit, output redaction and complete coverage on every run.

| Configuration | Alerts per run | Median first alert including startup | Median subsequent lines/second |
| --- | ---: | ---: | ---: |
| Baseline rules | 2 | 122.84 ms | 17,065.2 |
| 7653bd0 rules | 2 | 134.70 ms | 32,570.0 |
| Baseline rules + context model | 3 | 138.06 ms | 12,919.4 |
| 7653bd0 rules + context model | 3 | 137.45 ms | 25,548.9 |

These measurements include local process and pipe overhead. The baseline ran first on the same host. Revision 7653bd0 added required literal checks on short ASCII records. Median throughput rose 1.91× for rules and 1.98× with the model on this mostly ordinary, uncolored stream. Startup varies with host load. Styled records can require two scans.

## Replay the boundary and coverage tests

Use Python 3.12 with the formats extra installed. The commands copy the same benchmark scripts into a temporary baseline checkout. They run offline on built-in cases. For a standard installation, omit `--provider-formats` from both invocations.

```bash
set -eu
before="$(mktemp -d)"
git archive 7653bd020b29330909508845d764330fbaafdd35 | tar -x -C "$before"
cp -R scripts/benchmark_cases scripts/benchmark_context.py "$before/scripts/"
for suite in context transfer assignments holdout; do
  python "$before/scripts/benchmark_context.py" --suite "$suite" --provider-formats > "$before/$suite.json"
  python scripts/benchmark_context.py --suite "$suite" --provider-formats --baseline "$before/$suite.json"
done
python scripts/benchmark_coverage.py
```

The paired command exits 2 if an exact hit disappears, a fully covered target loses coverage or a quiet control starts alerting. It checks the dataset fingerprint, mode names and provider version before comparing. The `outcomes` field records one letter per target or control in input order. E means exact, C means wider complete, P means partial, M means missed, A means an alert and Q means quiet. The summary omits these strings. Check partial matches, extra findings, runtime and coverage separately.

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
