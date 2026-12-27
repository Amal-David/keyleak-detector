# Local secret detection benchmarks

Start with the [hybrid comparison](#hybrid-v1) to choose between the two optional classifiers. The [v4 comparison](#complete-credential-matches) measures the previous update against v3 on different inputs.

**Scope.** This is a development run on macOS ARM64 with Python 3.12.9. The unreleased KeyLeak build still reports version 0.9.1. Use the code and weights from the same Git revision as this report. No scanner used live credential validation. Only aggregate results are included here.

See the separate [weight-space and neural study](../../scripts/weight_lab/README.md) and its [frozen results](weight-study.json) for experiments after v4. Its documents and denominators differ from those below.

## Hybrid v1

**Decision.** Offer `--hybrid-model` alongside `--context-model` on local files, inspected text and guard input. Rules alone remain the default. Before opening the two test sets, the acceptance criteria were more exact targets, no net increase in benign documents flagged across the sets, unchanged native findings and a CPU-only model under 311,160 bytes. The public comparison below shows why v4 remains useful.

### Frozen synthetic comparison

Two agents wrote the [project](../../scripts/weight_lab/projects.py) and [operations](../../scripts/weight_lab/operations.py) generators separately without seeing the scanner or training examples. They supplied input digests before scoring. The classifier code, weights and thresholds were fixed before opening either set. The [paired results](hybrid.json) include the input and source hashes, scenario totals, losses and gains. The v4 counts also matched a separate run against commit `90ac01d`.

| Set | Exact v4 | Exact hybrid | Complete v4 → hybrid | Benign documents flagged v4 → hybrid |
| --- | ---: | ---: | ---: | ---: |
| Project excerpts | 677/690 | 684/690 | 677 → 684 | 35 → 5 of 720 |
| Operations | 508/880 | 520/880 | 531 → 543 | 13 → 13 of 880 |
| Total | 1,185/1,570 | 1,204/1,570 | 1,208 → 1,227 | 48 → 18 of 1,600 |

Exact recall rose from **75.5% to 76.7%**. Each exact finding matches both UTF-8 boundaries. A complete finding can be wider. The hybrid added 19 exact hits, lost no exact or complete hits, and triggered no new control alerts. Both versions preserved all 25 native findings and produced five unrelated spans on positive documents. Hybrid v1 still missed 341 targets entirely and found only part of two.

**Where the gains came from.** All 30 cleared alerts came from variations of a single Go secret-store lookup. The seven project gains came from PHP, TOML, TypeScript and XML. Operations gained nine exact targets in CI output and three in support messages. Chat stayed at 87/220 and application logs at 182/220. Repeated templates make these outcomes correlated. Do not extrapolate the reduction in alerts to production repositories.

The 3,000 documents and 1,570 labelled values were distinct. Neither set shared an exact text or labelled value with the other, the two development sets, or the 33,318 texts and 7,163 labelled values checked across the training inputs, synthetic augmentation and contrast pairs before training exclusions. Similar templates can still occur. Treat the published sets as regression fixtures.

### Design and development

The [integer network](../../keyleak/hybrid_model.py) reads at most 80 characters to the left and 64 to the right of a candidate. Nine binary inputs feed three threshold units with 27 directly assigned weights, three thresholds and three output weights. Two units require a credential binding and a mixed or varied value. The third recognizes metadata, lookups and labels. A positive score accepts a lead, a negative score rejects it and zero defers to v4. These decisions happen at the final role check, after the original candidate and provider checks. Neither the network nor v4 can suppress native findings.

On the [selection set](../../scripts/weight_lab/selection.py), reusing the first study's program at +7 and −6 raised exact hits from 545 to 582 but lost 23 earlier exact hits and raised 11 new alarms. The first binding-based variant mistook punctuation after some values for field labels. Development revisions narrowed the label and argument checks. Before the blind comparison the revised prototype reached 603/820 exact with 27/860 controls flagged, versus 545 and 36 for v4. On the [second development set](../../scripts/benchmark_cases/development.py) it reached 757/832 exact and 12/1,200 controls flagged, versus 702 and 22 for v4. These numbers informed the design.

**Cost.** Both modes use the same 192,086 bytes of learned trees. The entire additional Python module, including its integer weights and feature extraction, is 3,729 bytes. The wheel compresses those two files to 72,441 and 1,781 bytes respectively. Inference uses the Python standard library. On the 3,000 documents above, three timed passes after one warm-up per mode took a median of 4,641 ms of process CPU time with v4 and 4,806 ms with the hybrid (+3.6%). The order alternated each pass. These are in-memory `scan_text` measurements on a busy host, excluding file reads and CLI startup.

### Public eGemma comparison

The [repeat run](egemma-hybrid.json) used the same 3,851 generated snippets, input digest and line-level scoring as the [earlier comparison](#generated-text-and-lookalikes). All 8,290 labelled lines were in scope. A line hit can cover the wrong part of a secret. This public dataset was already known during development.

| Scanner | True positives | False positives | Precision | Recall | F1 |
| --- | ---: | ---: | ---: | ---: | ---: |
| KeyLeak rules | 276 | 0 | 100.0% | 12.9% | 22.8% |
| KeyLeak v4 | 1,474 | 23 | 98.5% | 68.8% | 81.0% |
| KeyLeak hybrid v1 | 1,482 | 28 | 98.1% | 69.1% | 81.1% |
| Gitleaks 8.30.1 | 778 | 24 | 97.0% | 36.3% | 52.8% |
| CredSweeper 1.5.9 | 543 | 437 | 55.4% | 25.3% | 34.8% |

The hybrid found eight more positive lines and flagged five more negative lines than v4. This small F1 change does not establish a general advantage. Review both configurations on approved examples from the intended workflow.

Run the following from a checkout. The first command uses only the included synthetic generators. For the second, prepare `$data/generated.jsonl` and the peer tools as described in [Reproduce from a checkout](#reproduce-from-a-checkout). The benchmark accepts both flags to launch separate scanners. Each scanner invocation accepts only one.

```bash
python -m scripts.weight_lab.hybrid
python scripts/benchmark_secrets.py --egemma "$data/generated.jsonl" --context-model --hybrid-model
```

## Complete credential matches

[Paired results](boundaries.json) compare [v3 at 210c1a4](https://github.com/Amal-David/keyleak-detector/commit/210c1a4ce78c2e558701eba074ae078affb70d08) with v4. Both use the built-in rules and `--context-model`. An exact hit starts and ends at the labelled boundaries. A wider hit is complete if it contains the entire value. A partial match overlaps only part of it. A control counts once if it triggers any alert.

### Two blind tests

Two evaluators independently wrote the [applications](../../scripts/benchmark_cases/applications.py) and [communications](../../scripts/benchmark_cases/communications.py) generators without reading the scanner, training data or earlier benchmarks. They verified the labels and supplied digests. The model, parser and decision thresholds were fixed before scoring either set. Neither set was used for follow-up tuning.

| Synthetic set | Exact before | Exact now | Partial before → now | Control alerts before → now |
| --- | ---: | ---: | ---: | ---: |
| Applications | 477/624 | 493/624 | 8 → 8 | 1 → 1 of 756 |
| Communications | 206/516 | 222/516 | 10 → 11 | 74 → 59 of 720 |

Across 2,532 documents, exact recall rose from **59.9% to 62.7%** (683 to 715 of 1,140). Control alerts fell from 75 to 60 of 1,476. Every previously exact or complete match survived. The communications set gained 16 exact matches but still missed 283 targets entirely. Twenty previously noisy controls became quiet and five previously quiet controls raised new alerts. That triggers the strict paired check even though the net count improved.

These are synthetic documents with correlated template variations. They do not establish an error rate on production software. The application set contained 624 unique target values and the communications set 516. Neither set shared an exact document or labelled value with the 33,275 distinct texts or 7,149 distinct credential values checked across the training and augmentation sources. All released sets are now regression data.

### Development and earlier tests

The release criterion was more exact hits without an increase in total control alerts across the two blind sets. A separate [development set](../../scripts/benchmark_cases/development.py) was used to compare candidate models and select thresholds. The selected model gained 100 exact hits on development and 32 on the two blind tests combined. The development improvement would overstate the gain on unseen examples.

| Synthetic set | Exact before | Exact now | Partial before → now | Control alerts before → now |
| --- | ---: | ---: | ---: | ---: |
| Development | 602/832 | 702/832 | 7 → 7 | 33 → 22 of 1,200 |
| Fresh | 416/672 | 424/672 | 0 → 0 | 23 → 5 of 840 |
| Exam | 514/840 | 579/840 | 11 → 11 | 91 → 68 of 1,050 |
| Panel | 454/640 | 468/640 | 0 → 0 | 36 → 17 of 832 |
| Generalization | 558/768 | 616/768 | 0 → 0 | 1 → 1 of 896 |
| Noise | — | — | — | 0 → 0 of 2,880 |
| Reserve | 424/480 | 447/480 | 5 → 5 | 32 → 4 of 720 |
| Validation | 538/648 | 543/648 | 0 → 0 | 21 → 21 of 756 |
| Prior holdout | 495/576 | 516/576 | 2 → 2 | 2 → 2 of 720 |
| Tamarillo | 343/497 | 373/497 | 0 → 0 | 5 → 5 of 137 |
| Weio | 18/28 | 18/28 | 10 → 10 | 0 → 0 of 24 |
| Assignments | 550/600 | 550/600 | 17 → 17 | 0 → 0 of 600 |
| Transfer | 321/504 | 323/504 | 12 → 12 | 21 → 22 of 720 |
| Context | 307/340 | 307/340 | 0 → 0 | 0 → 0 of 320 |

The earlier 13 suites were diagnostic only for this revision. With the broad model, exact hits rose from 4,938 to 5,164 of 6,593. Control alerts fell from 232 to 145 of 10,495, including 102 cleared alerts and 15 new ones. The model did not lose an exact target in that mode. With both model and formats enabled, the Fresh suite lost one previously exact target and gained three. The rules-only and formats-only outputs were unchanged on all sets.

**Strict paired failures.** Communications, Fresh, Exam, Panel and Transfer returned exit 2. The [JSON](boundaries.json) records each exit and the new and cleared alerts by mode. The paired comparison detects a new control alert, a lost exact or complete match and a new unrelated span on a positive document. It does not compare severity or secondary overlapping matches.

### Synthetic robustness benchmark

[Results by family](robustness.json) · [Upstream benchmark](https://github.com/umashankarak/secret-scanner-obfuscation-benchmark/tree/15eb47c4c7b3b359a3ae28436569160137948d85) · [Scorer](../../scripts/benchmark_robustness.py)

| Files with a finding | Rules, both revisions | Rules + model before | Rules + model now |
| --- | ---: | ---: | ---: |
| At the primary expected line | 2,926 | 6,923 | 7,652 |
| At any labelled line | 3,046 | 7,635 | 8,505 |
| At every labelled line | 2,597 | 6,743 | 7,472 |
| Anywhere in the file | 3,046 | 7,650 | 8,521 |

All 14,040 files are positive, including the 810 in the group called `control`. The scorer reads UTF-8 members in memory and checks finding start lines. The manifest is never sent to the scanner. An alert can point to a different string on that line. These counts cannot establish recovery of an encoded value, precision, or the number of individual regressions.

The primary-line score gained 729 files. Composition rose from 0 to 300 of 540 and splitting from 84 to 167 of 1,350. Finding the line does not mean that the scanner decoded or reconstructed the underlying credential.

### Earlier experiments

[The previous comparison](https://github.com/Amal-David/keyleak-detector/blob/7653bd020b29330909508845d764330fbaafdd35/docs/benchmarks/README.md) covers punctuation and padding in quoted assignments and the rejected retraining, calibration and model combination experiments.

## Release and log coverage

This historical comparison covers fa6f731 and a773d94. V4 does not change the shared rules.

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
| Rules + context model | 136 / 5 | 28 / 0 | 33 / 3 |
| Rules + formats | 119 / 2 | 18 / 0 | 29 / 0 |
| Rules + formats + focused model | 136 / 2 | 18 / 0 | 32 / 1 |
| Gitleaks | 110 / 0 | 5 / 0 | 15 / 4 |
| CredSweeper | 112 / 0 | 0 / 0 | 32 / 1 |

- [Tamarillo](https://huggingface.co/datasets/Tamarillo/agent-pii-secrets-2026/tree/6aff3d2484475f14b6cbb633308b083153d1a5e4) (Apache-2.0). From the 467-document Phi-4 test split, include the 166 documents containing password, API key, auth token, database URI or private key labels and the 137 hard negatives. Exclude 164 documents labelled solely for personal information. With both options KeyLeak flagged 24 more positive documents than CredSweeper and two more negatives. It matched 348 of 497 spans exactly and fully covered another 23. Only 91 of 166 positive documents had every labelled credential fully covered. The Qwen3 split contributed to training. With the broad model, exact hits rose from 343 to 373 and positive documents flagged rose from 134 to 136.
- [Weio](https://huggingface.co/datasets/weio-ops/pii-and-secret-redaction-eval-100/tree/2a57ba9ade2ca39ae137fc40d6e488bd1d8f511e) (MIT, free shard). Include API key, bearer token, PEM private key and benign rows. The model alone with built-in rules flagged all positive documents but covered only 18 values exactly. The other ten labels include the bearer scheme and separator. The scanner captured every credential byte in those ten cases and the original labels still score them as partial.
- [Secret Scan Corpus](https://huggingface.co/datasets/Javad787/secret-scan-corpus/tree/ed69c519c900c7d3c8991640da16587961d25847) (MIT). Use the root manifest's 100 file labels. Every synthetic credential deliberately contains a fake marker. KeyLeak with both options tied CredSweeper at 32 hits and one false alarm. The broad classifier gained one positive at the cost of two additional false alarms.

## Generated text and lookalikes

[Machine-readable results](egemma-generated.json) · [Dataset revision](https://huggingface.co/datasets/nekomimi-llc/egemma-pii-secrets-synthetic/tree/46103d2b35a1c67c0216becc3307e12009778eb3/generated)

The two input files contain 4,000 generated snippets. Keeping the first occurrence of each exact text left 3,851 documents with 2,144 positive and 6,146 negative lines. V4 found 94 more positive lines than v3 while flagging 23 negative lines, up from 13. Precision fell from 99.1% to 98.5%.

| Scanner | Hits | Misses | False alarms | Precision | Recall | F1 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| KeyLeak rules | 276 | 1868 | 0 | 100.0% | 12.9% | 22.8% |
| Rules + context model | 1474 | 670 | 23 | 98.5% | 68.8% | 81.0% |
| Rules + formats | 325 | 1819 | 5 | 98.5% | 15.2% | 26.3% |
| Rules + formats + focused model | 471 | 1673 | 11 | 97.7% | 22.0% | 35.9% |
| Gitleaks | 778 | 1366 | 24 | 97.0% | 36.3% | 52.8% |
| CredSweeper | 543 | 1601 | 437 | 55.4% | 25.3% | 34.8% |

## Code, logs and conversations

[Machine-readable results](egemma-context.json) · [Context split](https://huggingface.co/datasets/nekomimi-llc/egemma-pii-secrets-synthetic/tree/46103d2b35a1c67c0216becc3307e12009778eb3/secrets_in_context)

219 synthetic snippets contributed 144 positive and 308 negative lines. These examples include credentials that have no recognizable provider prefix. The training data comes from the same project. Scores on this split informed development.

| Scanner | Hits | Misses | False alarms | Precision | Recall | F1 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| KeyLeak rules | 17 | 127 | 2 | 89.5% | 11.8% | 20.9% |
| Rules + context model | 71 | 73 | 2 | 97.3% | 49.3% | 65.4% |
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

[Baseline timings](stream-baseline.json) · [V4 timings](stream.json) · [Benchmark script](../../scripts/benchmark_guard.py)

Each of five fresh processes per mode read 1,001 synthetic lines. The producer wrote one provider token, flushed, and waited for KeyLeak to emit the correct alert **before closing stdin**. It then sent 1,000 more lines, including a password and a second provider token. The harness checked positions, the gate exit, output redaction and complete coverage on every run.

| Configuration | Alerts per run | Median first alert including startup | Median subsequent lines/second |
| --- | ---: | ---: | ---: |
| V3 rules | 2 | 329.98 ms | 17,482.0 |
| V4 rules | 2 | 105.92 ms | 39,329.7 |
| V3 rules + model | 3 | 195.73 ms | 24,319.4 |
| V4 rules + model | 3 | 119.84 ms | 23,317.4 |

The baseline ran first. Throughput varied substantially even with identical rules. The model throughput ranges overlap. Startup and pipe timings depend on host load. A separate five-round [installed-wheel comparison](../../scripts/benchmark_inspect.py) alternated the order and checked the same synthetic markers and offsets. With the model enabled, median inspection time rose from 89 to 143 ms for the JavaScript bundle and from 348 to 413 ms for the service log. Measure on representative local inputs before enabling the model on a large tree.

## Replay the boundary and coverage tests

Use Python 3.12 with the formats extra installed. The commands copy the same benchmark scripts into a temporary baseline checkout. They run offline on built-in cases. For a standard installation, omit `--provider-formats` from both invocations.

```bash
set -eu
before="$(mktemp -d)"
git archive 210c1a4ce78c2e558701eba074ae078affb70d08 | tar -x -C "$before"
cp -R scripts/benchmark_cases scripts/benchmark_context.py scripts/benchmark_coverage.py "$before/scripts/"
regressions=0
for suite in applications communications development context transfer assignments holdout validation reserve generalization panel exam noise fresh; do
  python "$before/scripts/benchmark_context.py" --suite "$suite" --provider-formats > "$before/$suite.json"
  if python scripts/benchmark_context.py --suite "$suite" --provider-formats --baseline "$before/$suite.json" > "$before/$suite-current.json"; then
    echo "$suite passed"
  else
    code=$?
    [ "$code" -eq 2 ] && [ -s "$before/$suite-current.json" ] || exit "$code"
    echo "$suite reported a regression"
    regressions=2
  fi
done
echo "Paired status $regressions. Reports in $before"
python "$before/scripts/benchmark_coverage.py"
python scripts/benchmark_coverage.py
```

The paired command exits 2 on a lost exact match, a lost complete target, a new control alert or a new unrelated span in a positive record. Both runs must use the same scorer SHA-256, input fingerprint, modes and provider version. The runner checks group totals against outcomes. Positional hashes compare unrelated findings without recording credential values. The local `outcomes` field records E for exact, C for wider complete, P for partial, M for missed, A for an alert and Q for quiet. The published summary omits the per-record data. The loop collects every result. In CI, run `exit "$regressions"` after collecting the reports to propagate the paired status.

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

The opt-in `keyleak-gbt-v4` retains the 96 base trees and 200 context trees from v3. Its 260 additional trees learn the relationship between a value and the text on either side. The model considers whole quoted literals and individual tokens. A high score can add a lead. A strongly negative score can dismiss an existing model lead only when the surrounding text suggests metadata, a reference, an example or a field name. Provider-rule findings remain authoritative.

The role model uses histogram gradient boosting with depth five, 16 samples per leaf minimum, learning rate 0.11, L2 regularization of 1 and seed 37. At decision margins of +4 and −4 it beat the larger alternatives on development control alerts while retaining all previously exact targets. At those margins the 300-tree and 350-tree variants recovered seven and thirteen more targets respectively, but raised three and five more control alerts. The two new blind tests and previous public suites played no part in selection.

The weights grew from 77,790 to 192,086 bytes. The v4 wheel stores 72,441 compressed bytes for the weights. On Python 3.12.9 the decoded object used approximately 1.12 MB compared with 442 kB in v3, measured by the change in live allocations from `json.loads` with `tracemalloc`. This excludes the input buffer and other scanner memory.

Training uses the CC0 eGemma inputs above and the Apache-2.0 [Tamarillo Qwen3 training split](https://huggingface.co/datasets/Tamarillo/agent-pii-secrets-2026/tree/6aff3d2484475f14b6cbb633308b083153d1a5e4). The trainer checks four file digests and retains v3's exclusion of 43 training rows with eGemma context test values. It hashes downloaded documents to reserve about a fifth for export checks. The [role training generator](../../scripts/context_training_data.py) produces 24,000 synthetic examples, including contrast pairs with the same value under credential and benign labels, environment lookups and unrelated identifiers.

| Stage | Trees | Training candidates | Positive candidates | Export check candidates |
| --- | ---: | ---: | ---: | ---: |
| Base | 96 | 13,721 | 1,628 | 3,396 |
| Context | 200 | 34,302 | 4,517 | 7,268 |
| Role | 260 | 118,948 | 13,027 | 8,113 |

The base stage uses its original overlap labels. The other stages require an exact target and discard partial overlaps. All generated contrasts are for training only. The role export stores its intercept separately as a constant before the 260 trees. The trainer checks the exported scores against scikit-learn within 0.000001. Printed candidate counts omit runtime filters, so they cannot substitute for end-to-end results.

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

Independent training runs on this host produced identical bytes. The reference SHA-256 is `7231c41855aaebc6a1c69b4f8eaac33030276aa5faa26b702e10723896deb69e`.
