"""Rebuild the CPU classifiers from pinned synthetic training splits."""

import hashlib
import json
import math
import random
import string
import sys
from pathlib import Path

from sklearn.ensemble import GradientBoostingClassifier, HistGradientBoostingClassifier

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from keyleak.context_model import MIN_MARGIN, candidates, extended_features, features, margin, role_candidates
from keyleak.detectors import CONTEXT_CREDENTIAL
from keyleak.local_scanner import _is_placeholder
from scripts.benchmark_cases.public import SECRET_LABELS
from scripts.context_training_data import generate


SPLITS = {
    "secrets_in_context": "ec9407535b0979e83936b0afa91e5c17667de6118ade76bf88cc780bdd3f24e9",
    "llm_lookalikes": "d6c9a6e075bfe9164ad8da04ff454f0aea038d72c5a0714eb100cee8cfe34888",
    "test": "dd02011234c60b909024d1e6c4ca75301a43ddc2b56de776a9070813e0b1cf9a",
    "qwen3_train": "0def60a2864c86e1eb10aeeb77ae5b9f04edc73806c049e950beb2b6f9c3fe72",
}


def rows(directory, name):
    data = (directory / f"{name}.jsonl").read_bytes()
    if hashlib.sha256(data).hexdigest() != SPLITS[name]:
        raise ValueError(f"Unexpected data for {name}")
    for line in data.splitlines():
        row = json.loads(line)
        spans = row.get("spans", row.get("secrets"))
        if name == "qwen3_train":
            spans = [s for s in spans if s["label"] in SECRET_LABELS]
        yield row["text"], [(s["start"], s["end"]) for s in spans]


def contrast_pairs(excluded):
    rng = random.Random(4767)
    for _ in range(1900):
        alphabet = rng.choice([string.ascii_letters + string.digits, "abcdef0123456789",
                               string.ascii_letters + string.digits + "-_!%$", "ABDEFGHJKLMNPQRSTUVWXYZ23789"])
        value = "".join(rng.choices(alphabet, k=rng.choice([8, 11, 13, 16, 22, 24, 32, 36, 40, 48])))
        if value in excluded or _is_placeholder(value, CONTEXT_CREDENTIAL.min_match_length):
            continue
        credential = rng.choice(["client_secret", "token", "api_key", "password", "psk", "db_passwd",
                                 "serviceToken", "privateKey", "access_key", "refresh_token"])
        metadata = rng.choice(["credential_id", "status", "sample", "hash", "schema", "role", "trace",
                               "artifact_name", "assetKey", "apiVersion", "buildId", "session_count",
                               "request_id", "sku", "bundle", "uuid", "type", "name", "item", "code_version",
                               "checksum", "profile", "cssToken", "task_id", "file", "source", "salt",
                               "color", "display_name", "object_key"])
        template = rng.choice(['export {f}={v}', '"{f}": "{v}"', '{f}: {v}', "cfg.{f} = '{v}';",
                               'set("{f}", "{v}")', '{f} is {v}', 'agent --{f}={v}', '{f}={v}&id=012',
                               '{f} = "{v}"', '{f} => "{v}"'])
        for field in (credential, metadata):
            text = template.format(f=field, v=value)
            start = text.index(value)
            yield text, [(start, start + len(value))] if field == credential else []


def fit(directory, excluded, stage):
    if stage not in {"base", "context", "role"}:
        raise ValueError(f"Unknown stage {stage}")
    x, y, validation, dropped = [], [], [], 0
    sources = ["secrets_in_context", "llm_lookalikes"]
    if stage != "base":
        sources.extend(("qwen3_train", "contrast"))
    if stage == "role":
        sources.append("augmentation")
    propose = role_candidates if stage == "role" else candidates
    for name in sources:
        if name == "contrast":
            source = contrast_pairs(excluded)
        elif name == "augmentation":
            source = generate()
        else:
            source = rows(directory, name)
        for text, spans in source:
            if any(text[a:b] in excluded for a, b in spans):
                dropped += 1
                continue
            # Both sides of a generated contrast belong to training only.
            holdout = name in SPLITS and hashlib.sha256(text.encode()).digest()[0] < 51
            for match in propose(text):
                if _is_placeholder(match[0], CONTEXT_CREDENTIAL.min_match_length):
                    continue
                start, end = match.span()
                if stage != "base":
                    # Both additional stages learn exact intervals. Discard fragments
                    # instead of teaching it that part of a secret is benign.
                    label = (start, end) in spans
                    if not label and any(a < end and b > start for a, b in spans):
                        continue
                    vector = extended_features(text, start, end, features(text, start, end), role=stage == "role")
                else:
                    # A word inside a long connection string is not itself a secret.
                    label = any(3 * (min(end, b) - max(start, a)) >= 2 * max(b - a, end - start)
                                for a, b in spans)
                    vector = features(text, start, end)
                if holdout:
                    validation.append((vector, label))
                else:
                    x.append(vector)
                    y.append(label)
    if stage == "role":
        return train_role(x, y, validation, dropped)
    if stage == "context":
        return train_trees(x, y, validation, dropped, stage, count=200, leaf=20, seed=37)

    # Keep the original 96-tree model reproducible independently of the second stage.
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
    return train_trees(x, y, validation, dropped, stage, count=96, leaf=8, seed=19)


def train_role(x, y, validation, dropped):
    model = HistGradientBoostingClassifier(
        max_iter=260, max_depth=5, min_samples_leaf=16, learning_rate=0.11,
        l2_regularization=1, early_stopping=False, random_state=37,
    ).fit(x, y)

    def export(nodes, index=0):
        node = nodes[index]
        if node["is_leaf"]:
            return round(float(node["value"]), 8)
        # All features are integers. Histogram leaves already include shrinkage.
        return [int(node["feature_idx"]), math.floor(node["num_threshold"]),
                export(nodes, node["left"]), export(nodes, node["right"])]

    # scikit-learn's private export format is checked against its public predictions.
    trees = [round(float(model._baseline_prediction[0, 0]), 8)]
    trees.extend(export(tree.nodes) for tree, in model._predictors)
    verify_export(model, trees, y, validation, dropped, model.n_iter_, "role")
    return trees


def train_trees(x, y, validation, dropped, stage, *, count, leaf, seed):
    model = GradientBoostingClassifier(n_estimators=count, max_depth=4, min_samples_leaf=leaf,
                                       learning_rate=0.12, init="zero", random_state=seed).fit(x, y)

    def export(tree, index=0):
        if tree.children_left[index] == -1:
            return round(float(tree.value[index, 0, 0]) * model.learning_rate, 9)
        return [int(tree.feature[index]), int(tree.threshold[index]),
                export(tree, tree.children_left[index]), export(tree, tree.children_right[index])]

    trees = [export(estimator.tree_) for estimator, in model.estimators_]
    verify_export(model, trees, y, validation, dropped, count, stage)
    return trees


def verify_export(model, trees, y, validation, dropped, count, stage):
    expected = model.decision_function([vector for vector, _ in validation])
    scores = [margin(vector, trees) for vector, _ in validation]
    if max(abs(a - b) for a, b in zip(scores, expected)) > 1e-6:
        raise ValueError("Exported model diverges from the fitted classifier")
    print(f"Excluded {dropped} rows. Trained on {len(y)} candidates with {sum(y)} positives.")
    print(f"Export check for {stage} ({count} trees) on {len(validation)} held-out candidates "
          f"with {sum(label for _, label in validation)} positives. Scanner gates excluded.")
    if stage == "role":
        rejected = [label for score, (_, label) in zip(scores, validation) if score < -4]
        print(f"margin < -4: {sum(rejected)} true, {len(rejected) - sum(rejected)} false")
    for cutoff in (0, 0.5, MIN_MARGIN, 2, 3, 3.5, 4):
        hits = [label for score, (_, label) in zip(scores, validation) if score >= cutoff]
        print(f"margin >= {cutoff}: {sum(hits)} true, {len(hits) - sum(hits)} false")


def train(directory):
    # Use the reference labels only to exclude overlapping rows.
    excluded = {text[a:b] for text, spans in rows(directory, "test") for a, b in spans}
    weights = {stage: fit(directory, excluded, stage) for stage in ("base", "context", "role")}
    path = ROOT / "keyleak" / "context_model.json"
    payload = (json.dumps(weights, separators=(",", ":")) + "\n").encode()
    if len(payload) > 4 * 77_790:
        raise ValueError("Model exceeds the four-times-v3 weight budget")
    path.write_bytes(payload)


if __name__ == "__main__":
    train(Path(sys.argv[1]))
