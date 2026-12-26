"""Rebuild the optional local classifier from pinned CC0 synthetic data only."""

import hashlib
import json
import random
import string
import sys
from pathlib import Path

from sklearn.ensemble import GradientBoostingClassifier

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from keyleak.context_model import MIN_MARGIN, candidates, features, margin
from keyleak.detectors import CONTEXT_CREDENTIAL
from keyleak.local_scanner import _is_placeholder


SPLITS = {
    "secrets_in_context": "ec9407535b0979e83936b0afa91e5c17667de6118ade76bf88cc780bdd3f24e9",
    "llm_lookalikes": "d6c9a6e075bfe9164ad8da04ff454f0aea038d72c5a0714eb100cee8cfe34888",
    "test": "dd02011234c60b909024d1e6c4ca75301a43ddc2b56de776a9070813e0b1cf9a",
}


def rows(directory, name):
    data = (directory / f"{name}.jsonl").read_bytes()
    if hashlib.sha256(data).hexdigest() != SPLITS[name]:
        raise ValueError(f"Unexpected data for {name}")
    for line in data.splitlines():
        row = json.loads(line)
        yield row["text"], [(s["start"], s["end"]) for s in row.get("spans", row.get("secrets"))]


def train(directory):
    # The reference split shares some synthetic values with training. Use its
    # labels only to exclude whole overlapping rows, never to fit or tune.
    excluded = {text[a:b] for text, spans in rows(directory, "test") for a, b in spans}
    x, y, validation, dropped = [], [], [], 0
    for name in ("secrets_in_context", "llm_lookalikes"):
        for text, spans in rows(directory, name):
            if any(text[a:b] in excluded for a, b in spans):
                dropped += 1
                continue
            holdout = hashlib.sha256(text.encode()).digest()[0] < 51
            for match in candidates(text):
                if _is_placeholder(match[0], CONTEXT_CREDENTIAL.min_match_length):
                    continue
                start, end = match.span()
                # A word inside a long connection string is not itself a secret.
                label = any(3 * (min(end, b) - max(start, a)) >= 2 * max(b - a, end - start)
                            for a, b in spans)
                vector = features(text, start, end)
                if holdout:
                    validation.append((vector, label))
                else:
                    x.append(vector)
                    y.append(label)
    # Identical synthetic values under different field names isolate the context signal.
    rng = random.Random(417)
    for _ in range(300):
        alphabet = rng.choice([string.ascii_letters + string.digits, "abcdef0123456789",
                               string.ascii_letters + string.digits + "_-!@"])
        value = "".join(rng.choices(alphabet, k=rng.choice([12, 16, 20, 24, 32, 40])))
        if value in excluded or _is_placeholder(value, CONTEXT_CREDENTIAL.min_match_length):
            continue
        positive = rng.choice(["password", "api_key", "access_token", "secret", "session_token"])
        negative = rng.choice(["public_key", "request_id", "client_id", "checksum", "token_hash"])
        for field in (positive, negative):
            prefix = f'"{field}": "'
            text = prefix + value + '"'
            x.append(features(text, len(prefix), len(text) - 1))
            y.append(field == positive)
    model = GradientBoostingClassifier(n_estimators=96, max_depth=4, min_samples_leaf=8,
                                       learning_rate=0.12, init="zero", random_state=19).fit(x, y)

    def export(tree, index=0):
        if tree.children_left[index] == -1:
            return round(float(tree.value[index, 0, 0]) * model.learning_rate, 9)
        return [int(tree.feature[index]), int(tree.threshold[index]),
                export(tree, tree.children_left[index]), export(tree, tree.children_right[index])]

    trees = [export(estimator.tree_) for estimator, in model.estimators_]
    expected = model.decision_function([vector for vector, _ in validation])
    scores = [margin(vector, trees) for vector, _ in validation]
    if max(abs(a - b) for a, b in zip(scores, expected)) > 1e-6:
        raise ValueError("Exported model diverges from the fitted classifier")
    print(f"Excluded {dropped} rows. Trained on {len(y)} candidates with {sum(y)} positives.")
    print(f"Validated {len(validation)} candidates with {sum(label for _, label in validation)} positives.")
    for cutoff in (0, 1, MIN_MARGIN, 2, 3, 4):
        hits = [label for score, (_, label) in zip(scores, validation) if score >= cutoff]
        print(f"margin >= {cutoff}: {sum(hits)} true, {len(hits) - sum(hits)} false")
    (ROOT / "keyleak" / "context_model.json").write_text(
        json.dumps(trees, separators=(",", ":")) + "\n", encoding="utf-8",
    )


if __name__ == "__main__":
    train(Path(sys.argv[1]))
