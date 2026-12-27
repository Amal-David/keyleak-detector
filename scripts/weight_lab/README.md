# Can hand-written weights improve KeyLeak?

**The first study kept v4.** The selected experiment added three exact matches on 1,482 targets without adding a control alert. A more expensive voting system added 22, but it raised two additional control alerts during selection. Choosing it after looking at the independent results would require another blind comparison.

The [follow-up study](../../docs/benchmarks/README.md#hybrid-v1) tested a different design. Hybrid v1 uses a [three-unit integer network](../../keyleak/hybrid_model.py) for explicit credential bindings, metadata and lookups. It delegates uncertain cases to v4. The new `--hybrid-model` flag runs this version. The earlier experimental weights below remain outside the scanner. Run `python -m scripts.weight_lab.hybrid` to replay the [paired comparison](../../docs/benchmarks/hybrid.json).

[Aggregate results and SHA-256 digests](../../docs/benchmarks/weight-study.json) · [Built-in model](../../keyleak/context_model.py)

## What was programmed

The [program](program.py) constructs a small integer network from scratch. Its [weight file](program.json) is 3,526 bytes, including its vocabulary. No optimizer, training examples or fitted checkpoint are used to construct it. The program reflects prior knowledge of the task, including the earlier KeyLeak work.

1. Each of 112 words selects a row in an eight-channel embedding table. Local max pooling separates the words before and after the proposed value.
2. The pooled activations and explicit character and syntax features form 15 binary inputs. A hidden unit receives weight +1 from each required input and −1 from each inhibitor. Its bias is one minus the number of required inputs. Clipping its output to [0, 1] makes it fire only when all requirements are met and no inhibitor is present.
3. The output layer sums 12 signed contributions. For example, one unit supports an opaque value near a password label. Another subtracts evidence for metadata. The decision threshold is 4. Scores are not probabilities.

The [tests](../../tests/test_weight_lab.py) compare this network against direct Boolean evaluation on every one of the 32,768 possible feature vectors. That checks the implementation of the intended logic. It does not establish that the logic is correct for unfamiliar software.

### Try changing a weight

From the checkout root, this example changes one output weight in memory and shows its effect. It uses one generated nonfunctional literal. The saved files and CLI stay unchanged.

```bash
python - <<'PY'
from scripts.weight_lab.program import Program, compile_weights, hidden_state
weights = compile_weights()
model = Program(weights)
value = "Zf4xp" + "c9y7Yx4wR7iQ"
for name in ("password", "password hash", "apiKey"):
    prefix = name + ' = "'
    text = prefix + value + '"'
    start, end = len(prefix), len(text) - 1
    before = model(text, start, end)
    hidden = hidden_state(model.features(text, start, end), weights)
    weights["output"][0] = 0
    after = model(text, start, end)
    weights["output"][0] = 4
    print(name, "unit active", hidden[0], "before", before, "after", after)
PY
```

## Comparison

The 1,600-document [selection workload](selection.py) was available for development. The weights, candidate policies and decision thresholds were frozen before scoring [Unseen](unseen.py) and [Workflows](workflows.py). Two independent evaluators generated the latter sets without seeing scanner code or training examples. The comparisons use synthetic text only. No candidate was tested against a provider.

The two evaluation sets contain 1,380 positive documents, 1,482 exact targets and 1,692 benign controls. A target counts only when both UTF-8 boundaries match. A control counts once if it raises any alert. An extra span is a finding in a positive document that overlaps none of its targets. The denominators differ from [the v4 release benchmarks](../../docs/benchmarks/README.md).

| Method | Development exact / 820 | Development alerts / 860 | Blind exact / 1,482 | Blind alerts / 1,692 | Blind extra spans |
| --- | ---: | ---: | ---: | ---: | ---: |
| v4 | 545 | 36 | 1,147 | 43 | 21 |
| Programmed network | 471 | 44 | 868 | 0 | 0 |
| Character CNN | 502 | 90 | 1,029 | 21 | 77 |
| Supervised student | 514 | 87 | 839 | 41 | 45 |
| Distilled student | 453 | 65 | 689 | 34 | 44 |
| Sequence tagger | 559 | 37 | 1,120 | 23 | 37 |
| v4 + agreement, selected | 568 | 36 | 1,150 | 43 | 21 |
| v4 + vote, exploratory | 598 | 38 | 1,169 | 43 | 21 |

All methods retain native rules. Standalone models replace v4's generic classifier. The two add-ons keep all v4 matches by construction. They can only add non-overlapping spans that pass v4's eligibility checks. The programmed network, CNN and students use the same candidate generator and placeholder filter. The tagger proposes its own intervals. Training data and candidate generation differ across methods, so the table compares complete pipelines.

**Why the zeros need context.** V4 itself flagged zero of the 1,092 Unseen controls. All 43 v4 control alerts came from the 600 Workflows controls. The programmed model alone cleared those 43 and found 39 exact targets v4 missed, but lost 318 v4 exact hits. The single selected rule recovered one additional hit on Unseen and two on Workflows. A zero alert count on synthetic controls is not a guarantee about production logs.

The development set and both evaluation sets had no exact text or labelled value overlaps with the training inputs checked. Variations of the same templates are correlated. These sets are now public and should be treated as regression fixtures. No claims about real incident rates, validated credentials or external rankings follow from these results.

## Learned models and combinations

- [Character CNN](neural.py). A 48-character left window, 32 character classes for the value and a 24-character right window feed 32 width-five filters and six pooled regions. The left window is reversed. The CNN trained for six passes on 53,445 generated candidates, including 8,677 exact positives. Its quantized parameter payload is 11,120 bytes.
- [Students](neural.py). Both use 29 features including the programmed inputs and 32 hidden units. Both trained on 34,681 candidates. The supervised student uses hard labels. The distilled student blends 60% hard labels and 40% softened CNN predictions at temperature 2. Each has a 1,224-byte quantized payload. JSON serialization adds overhead. The neural experiments quantize weights per output channel to signed eight-bit integers, then restore them to floating point for CPU inference.
- [Sequence tagger](tagger.py). An averaged structured perceptron scores candidate intervals. Dynamic programming selects a non-overlapping set. Its 1,042 hashed feature weights occupy 20,166 bytes in JSON. The baseline penalty is 12. The tagger also used the three downloaded synthetic training splits described below. The CNN and students used [generated training examples](../context_training_data.py) only.
- [Agreement](compare.py). Add a span only if the programmed score reaches 4 and the tagger selects the identical span with penalty 35. Its two weight files total 23,692 bytes. The less conservative penalty 12 added 47 development hits and two control alerts. At penalty 35 the extra hits fell to 23 and the additional control alerts fell to zero.
- [Vote](compare.py). At least three of the programmed network, CNN, distilled student and tagger at penalty 12 must agree. Neural logits use a cutoff of 1.5. This alternative remained exploratory.

## Simulated reviewer feedback

The [feedback experiment](feedback.py) used only the development set. It asks how well the programmed score band and the tagger's decision predict whether a candidate exactly matches a labelled target. It holds out entire scenarios across five folds and retains only counts in memory. This is a simulation, with no collection of user data or changes to the scanner.

Across 5,356 candidates from 20 scenarios, 729 had exact labels. A constant prevalence estimate had a Brier score of 0.118003. Pooled feedback lowered it to 0.034870. Separate estimates for log, structured and prose inputs scored 0.035353. Lower is better. Splitting by input type did not improve calibration here. These results exclude credentials the candidate generator missed and do not estimate whether a real credential is active.

## Replay locally

Run from a Python 3.12 source checkout with KeyLeak's normal dependencies. The base comparison needs no neural runtime. The full comparison uses CPU PyTorch 2.10.0 in an isolated environment.

```bash
python -m pytest tests/test_weight_lab.py
python -m scripts.weight_lab.compare selection
python -m scripts.weight_lab.compare unseen
python -m scripts.weight_lab.compare workflows
python -m scripts.weight_lab.feedback

# In a separate experiment environment with KeyLeak installed
python -m pip install 'torch==2.10.0'
for suite in selection unseen workflows; do
  python -m scripts.weight_lab.compare "$suite" --neural
done
```

The runner validates each suite's digest, reads local JSON weights and prints aggregate scores only. Check the artifact digests in its output against the report. Weight files and study dependencies are outside the scanner package.

To rebuild, work in a disposable checkout. These commands overwrite experimental weights. The tagger needs scikit-learn 1.10.0 for the existing trainer imports. Prepare the [pinned training files](../../docs/benchmarks/README.md#rebuild-the-model) in `$data`. Only `secrets_in_context.jsonl`, `llm_lookalikes.jsonl` and `qwen3_train.jsonl` are used by the tagger. The neural trainer uses no downloaded corpus. Different machines or training runtimes may produce different learned weights.

```bash
python -m scripts.weight_lab.program
python -m scripts.weight_lab.tagger "$data"
python -m scripts.weight_lab.neural
```

## Research behind the experiment

- [Sparks of Weight-Space Programming](https://rikiyat.github.io/blog/weight-space-programming/) and the authors' [explicit assignments in Experiment 5](https://github.com/RikiyaT/lm_understand-logs/blob/main/exp5_write_from_scratch/runs/breakout/reply/answer.md). These motivated writing weights for interpretable units and checking their individual effects.
- [Tracr](https://github.com/google-deepmind/tracr/blob/main/tracr/compiler/assemble.py) and its [technical report](https://arxiv.org/abs/2301.05062). The separation between a program and its compiled matrices inspired the small weight compiler here.
- [Interpretable weight-space programming](https://github.com/csinva/weight-space-programming-autoresearch) and [paper](https://arxiv.org/abs/2611.18114). Feedback used to choose a rule makes those inputs development data, even without gradient training.
- [Weight-Space Programming Doesn't Need Transformers](https://github.com/effl-lab/Weight-Space-Programming) and [paper](https://arxiv.org/abs/2611.22055). This motivated testing a small explicit table and readout without a transformer.

The experiments use original KeyLeak implementations. No third-party model code or weights from those research repositories were run.
