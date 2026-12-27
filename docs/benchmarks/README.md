# Local secret detection benchmarks

Use the Fresh set to judge the change on previously unseen synthetic data. The public scanner comparisons show how many alerts a reviewer would receive. Document-level hits can hide partial matches.

**Scope.** This is a development run on macOS ARM64 with Python 3.12.9. The unreleased KeyLeak build still reports version 0.9.1. Use the code and weights from the same Git revision as this report. No scanner used live credential validation. Only aggregate results are included here.

## Complete credential matches

[Paired results](boundaries.json) compare [a773d94](https://github.com/Amal-David/keyleak-detector/commit/a773d94d252284dc15dce12c5a9800b4723a9132) with this revision. Both scans use the built-in rules and `--context-model`. Exact hits have the labelled start and end. A wider match counts as complete if it contains the entire value. Partial matches overlap only part of a value. Each control counts once if it triggers any alert.

| Synthetic set | Exact before | Exact now | Partial before → now | Control alerts before → now |
| --- | ---: | ---: | ---: | ---: |
| Fresh | 374/672 | 416/672 | 0 → 0 | 23 → 23 of 840 |
| Exam | 470/840 | 514/840 | 11 → 11 | 91 → 91 of 1,050 |
| Panel | 423/640 | 454/640 | 0 → 0 | 36 → 36 of 832 |
| Generalization | 506/768 | 558/768 | 0 → 0 | 19 → 1 of 896 |
| Noise | — | — | — | 48 → 0 of 2,880 |
| Reserve | 410/480 | 424/480 | 5 → 5 | 32 → 32 of 720 |
| Validation | 532/648 | 538/648 | 0 → 0 | 21 → 21 of 756 |
| Prior holdout | 475/576 | 495/576 | 2 → 2 | 2 → 2 of 720 |
| Tamarillo | 336/497 | 343/497 | 0 → 0 | 5 → 5 of 137 |
| Weio | 18/28 | 18/28 | 10 → 10 | 0 → 0 of 24 |
| Assignments | 539/600 | 550/600 | 16 → 17 | 0 → 0 of 600 |
| Transfer | 316/504 | 321/504 | 12 → 12 | 21 → 21 of 720 |
| Context | 307/340 | 307/340 | 0 → 0 | 0 → 0 of 320 |

**Blind evaluation.** The final model and scanner were fixed before opening Fresh. An independent evaluator generated these 1,512 unique records. Exact coverage rose from 55.7% to 61.9%, with the same 23 control alerts. The scanner still missed 256 of 672 values. Reused templates limit generalization. All these sets are now public regression data.

**Development history.** Other evaluators supplied Generalization, Panel, Exam and Noise. The first Generalization run gained 54 exact matches and added one control alert on an identifier. The next candidate gained 42 on Panel but added 12 control alerts. A later version gained 46 on Exam and added one control alert. These results informed changes to cue distance, reference handling, metadata exclusions and training. Noise has only benign records. All 48 cleared alerts in that set came from the same localization-key template. The other eight suites were already available for development.

**Paired checks.** Across all 13 sets, exact hits rose from 4,706 to 4,938 of 6,593. Control alerts fell from 298 to 232 of 10,495. These totals include the metadata changes and are weighted by example count. No mode lost a previously exact or complete target, flagged a previously quiet control or added an unrelated span on a positive record. One more target received a partial match with the broad model. The checks can miss changes in severity and secondary matches overlapping an existing target.

**Overlap check.** No exact text or labelled target from the five new sets occurred among the 6,160 distinct texts or 3,663 labelled credential values in the three downloaded training inputs. The same checks found no overlap for Tamarillo's Phi-4 test split or Weio. Similar templates may still occur, especially across the two Tamarillo splits.

### Synthetic robustness benchmark

[Results by family](robustness.json) · [Upstream benchmark](https://github.com/umashankarak/secret-scanner-obfuscation-benchmark/tree/15eb47c4c7b3b359a3ae28436569160137948d85) · [Scorer](../../scripts/benchmark_robustness.py)

| Files with a finding | Rules, both revisions | Rules + model before | Rules + model now |
| --- | ---: | ---: | ---: |
| At the primary expected line | 2,926 | 6,923 | 6,923 |
| At any labelled line | 3,046 | 7,633 | 7,635 |
| At every labelled line | 2,597 | 6,743 | 6,743 |
| Anywhere in the file | 3,046 | 7,639 | 7,650 |

All 14,040 files are positive, including the 810 in the group called `control`. The scorer reads UTF-8 members in memory and checks finding start lines. The manifest is never sent to the scanner. An alert can point to a different string on that line. These counts cannot establish recovery of an encoded value, precision, or the number of individual regressions.

The primary-line score stayed flat in every family. Composition remained at 0 of 540 and splitting at 84 of 1,350. The extra 11 file alerts did not increase the count of files with hits on every labelled line.

### Earlier experiments

[The previous comparison](https://github.com/Amal-David/keyleak-detector/blob/7653bd020b29330909508845d764330fbaafdd35/docs/benchmarks/README.md) covers punctuation and padding in quoted assignments and the rejected retraining, calibration and model combination experiments.

## Release and log coverage

This rules-only comparison covers fa6f731 and a773d94. V3 does not change the shared rules.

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

- [Tamarillo](https://huggingface.co/datasets/Tamarillo/agent-pii-secrets-2026/tree/6aff3d2484475f14b6cbb633308b083153d1a5e4) (Apache-2.0). From the 467-document Phi-4 test split, include the 166 documents containing password, API key, auth token, database URI or private key labels and the 137 hard negatives. Exclude 164 documents labelled solely for personal information. With both options KeyLeak flagged 24 more positive documents than CredSweeper and two more negatives. It matched 348 of 497 spans exactly and fully covered another 23. Only 91 of 166 positive documents had every labelled credential fully covered. The separate Qwen3 training split contributed to v3. The broad model rose from 336 to 343 exact matches without changing the document counts.
- [Weio](https://huggingface.co/datasets/weio-ops/pii-and-secret-redaction-eval-100/tree/2a57ba9ade2ca39ae137fc40d6e488bd1d8f511e) (MIT, free shard). Include API key, bearer token, PEM private key and benign rows. The model alone with built-in rules flagged all positive documents but covered only 18 values exactly. The other ten labels include the bearer scheme and separator. The scanner captured every credential byte in those ten cases and the original labels still score them as partial.
- [Secret Scan Corpus](https://huggingface.co/datasets/Javad787/secret-scan-corpus/tree/ed69c519c900c7d3c8991640da16587961d25847) (MIT). Use the root manifest's 100 file labels. Every synthetic credential deliberately contains a fake marker. KeyLeak with both options tied CredSweeper at 32 hits and one false alarm. The broad classifier gained one positive at the cost of two additional false alarms.

## Generated text and lookalikes

[Machine-readable results](egemma-generated.json) · [Dataset revision](https://huggingface.co/datasets/nekomimi-llc/egemma-pii-secrets-synthetic/tree/46103d2b35a1c67c0216becc3307e12009778eb3/generated)

The two input files contain 4,000 generated snippets. Keeping the first occurrence of each exact text left 3,851 files with 2,144 positive and 6,146 negative lines. With the context model, KeyLeak found 1,104 more positive lines than the rules alone. Its false alarm rate was 13/6,146 (0.21%).

| Scanner | Hits | Misses | False alarms | Precision | Recall | F1 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| KeyLeak rules | 276 | 1868 | 0 | 100.0% | 12.9% | 22.8% |
| Rules + context model | 1380 | 764 | 13 | 99.1% | 64.4% | 78.0% |
| Rules + formats | 325 | 1819 | 5 | 98.5% | 15.2% | 26.3% |
| Rules + formats + focused model | 469 | 1675 | 11 | 97.7% | 21.9% | 35.7% |
| Gitleaks | 778 | 1366 | 24 | 97.0% | 36.3% | 52.8% |
| CredSweeper | 543 | 1601 | 437 | 55.4% | 25.3% | 34.8% |

## Code, logs and conversations

[Machine-readable results](egemma-context.json) · [Context split](https://huggingface.co/datasets/nekomimi-llc/egemma-pii-secrets-synthetic/tree/46103d2b35a1c67c0216becc3307e12009778eb3/secrets_in_context)

219 synthetic snippets contributed 144 positive and 308 negative lines. These examples include credentials that have no recognizable provider prefix. The training data comes from the same project. Scores on this split informed development.

| Scanner | Hits | Misses | False alarms | Precision | Recall | F1 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| KeyLeak rules | 17 | 127 | 2 | 89.5% | 11.8% | 20.9% |
| Rules + context model | 68 | 76 | 2 | 97.1% | 47.2% | 63.6% |
| Rules + formats | 24 | 120 | 2 | 92.3% | 16.7% | 28.2% |
| Rules + formats + focused model | 47 | 97 | 2 | 95.9% | 32.6% | 48.7% |
| Gitleaks | 13 | 131 | 2 | 86.7% | 9.0% | 16.4% |
| CredSweeper | 23 | 121 | 1 | 95.8% | 16.0% | 27.4% |

## PSTU credentials

[Machine-readable results](pstu.json) · [PSTU synthetic dataset](https://huggingface.co/datasets/Hodfa71/pstu-synthetic-secrets/tree/1cca552818e00ea1e60d9cab84f5337d9e88f30b)

Only the 56 rows marked `credential` were included. The scorer used each row's `secret` text and the first location of `secret_value`. Instructions and decoys were excluded. This is a secondary use of a memorization dataset. Its seven negative lines are too few for a useful false-alarm estimate. A dash means the tool made no predictions and precision is undefined.

| Scanner | Hits | Misses | False alarms | Precision | Recall | F1 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| KeyLeak rules | 3 | 53 | 0 | 100.0% | 5.4% | 10.2% |
| Rules + context model | 35 | 21 | 0 | 100.0% | 62.5% | 76.9% |
| Rules + formats | 3 | 53 | 0 | 100.0% | 5.4% | 10.2% |
| Rules + formats + focused model | 30 | 26 | 0 | 100.0% | 53.6% | 69.8% |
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

[Baseline timings](stream-baseline.json) · [V3 timings](stream.json) · [Benchmark script](../../scripts/benchmark_guard.py)

Each of five fresh processes per mode read 1,001 synthetic lines. The producer wrote one provider token, flushed, and waited for KeyLeak to emit the correct alert **before closing stdin**. It then sent 1,000 more lines, including a password and a second provider token. The harness checked positions, the gate exit, output redaction and complete coverage on every run.

| Configuration | Alerts per run | Median first alert including startup | Median subsequent lines/second |
| --- | ---: | ---: | ---: |
| a773d94 rules | 2 | 171.26 ms | 35,691.5 |
| Current rules | 2 | 138.87 ms | 31,558.4 |
| a773d94 rules + v2 | 3 | 186.36 ms | 22,184.3 |
| Current rules + v3 | 3 | 141.50 ms | 22,683.7 |

The baseline ran first on the same host. The model throughput ranges overlap, and throughput changed even for the unchanged rules. The stream consists mostly of clean records. Inputs with many uncertain values near credential labels can cost more CPU because they trigger the second model. These short measurements include process and pipe overhead.

## Replay the boundary and coverage tests

Use Python 3.12 with the formats extra installed. The commands copy the same benchmark scripts into a temporary baseline checkout. They run offline on built-in cases. For a standard installation, omit `--provider-formats` from both invocations.

```bash
set -eu
before="$(mktemp -d)"
git archive a773d94d252284dc15dce12c5a9800b4723a9132 | tar -x -C "$before"
cp -R scripts/benchmark_cases scripts/benchmark_context.py scripts/benchmark_coverage.py "$before/scripts/"
for suite in context transfer assignments holdout validation reserve generalization panel exam noise fresh; do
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

The opt-in `keyleak-gbt-v3` uses two gradient-boosted classifiers. The original 96 depth-four trees are identical to v2. A second set of 200 depth-four trees judges eligible candidates declined by the first stage. It uses 65 features, including the nearest credential cue, field syntax and character runs. Rules retain precedence.

The weights grew from 26,562 to 77,790 bytes. The wheel stores 30,538 compressed bytes for the weights. On Python 3.12.9, loading the JSON from bytes allocated approximately 442 kB for the decoded object, compared with 150 kB for v2. This measures the change in live Python allocations from `json.loads` using `tracemalloc`. It excludes the input buffer and other scanner memory.

Training uses the CC0 eGemma inputs above and the Apache-2.0 [Tamarillo Qwen3 training split](https://huggingface.co/datasets/Tamarillo/agent-pii-secrets-2026/tree/6aff3d2484475f14b6cbb633308b083153d1a5e4). The Phi-4 split was used for evaluation and development. The trainer checks four file digests and uses the eGemma context test labels to exclude 43 overlapping training records. A hash of each remaining document reserves about one fifth for export checks. Additional synthetic contrasts put the same value under credential and benign labels.

| Stage | Trees | Training candidates | Positive candidates | Export check candidates |
| --- | ---: | ---: | ---: | ---: |
| Base | 96 | 13,721 | 1,628 | 3,396 |
| Context | 200 | 34,302 | 4,517 | 7,268 |

The base stage uses its original overlap labels. The second requires an exact target and discards partial overlaps. Both members of each generated contrast pair are for training only. Candidate counts exclude strings that failed the candidate or placeholder checks. The trainer compares each exported model's scores to scikit-learn within 0.000001. Its printed per-stage counts omit runtime filters and cannot substitute for the end-to-end benchmarks.

Use a disposable checkout because training overwrites the bundled weights. In a Python 3.12.9 environment with KeyLeak's dependencies and scikit-learn 1.10.0, keep the `data` and `base` variables from above and run

```bash
cp "$data/context.jsonl" "$data/test.jsonl"
for split in secrets_in_context llm_lookalikes; do
  curl -fsSL "$base/$split/train.jsonl" -o "$data/$split.jsonl"
done
curl -fsSL 'https://huggingface.co/datasets/Tamarillo/agent-pii-secrets-2026/resolve/6aff3d2484475f14b6cbb633308b083153d1a5e4/data/qwen3_train.jsonl' -o "$data/qwen3_train.jsonl"
python scripts/train_context_model.py "$data"
shasum -a 256 keyleak/context_model.json
```

Two runs on this host produced identical bytes. The reference SHA-256 is `116c47063a3eda47e327c5b80dfc29268dd59aa7954bc375e2f5dec3eb6356b7`.
