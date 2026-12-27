"""Small character model. Context is lowercased, literal letters and digits are replaced by their classes."""

import json
import random
from itertools import batched
from pathlib import Path

import torch
from torch import nn
from torch.nn import functional as F

from keyleak.context_model import role_candidates
from keyleak.local_scanner import _is_placeholder
from scripts.context_training_data import generate
from .program import Program, compile_weights

HERE = Path(__file__).resolve().parent


def encode(text, start, end):
    # Fixed boundaries keep the candidate separate from adjacent punctuation.
    left = text[max(0, start - 48) : start].lower()[::-1]
    right = text[end : end + 24].lower()
    value = "".join(
        "A" if c.isupper() else "a" if c.islower() else "0" if c.isdigit() else c
        for c in text[start:end]
    )

    def segment(s, n):
        return [ord(c) if 0 < ord(c) < 128 else 1 for c in s[:n]] + [0] * max(
            n - len(s), 0
        )

    return segment(left, 48) + segment(value, 32) + segment(right, 24)


class CharacterCNN(nn.Module):
    def __init__(self):
        super().__init__()
        self.embedding = nn.Embedding(128, 8, padding_idx=0)
        self.convolution = nn.Conv1d(8, 32, 5, padding=2)
        self.classifier = nn.Sequential(
            nn.Linear(32 * 6, 40), nn.ReLU(), nn.Linear(40, 1)
        )

    def forward(self, x):
        state = F.relu(self.convolution(self.embedding(x).transpose(1, 2)))
        groups = state.split((12, 12, 24, 16, 16, 24), dim=2)
        pooled = torch.cat([g.amax(2) for g in groups], 1)
        return self.classifier(pooled).squeeze(1)


def train():
    random_source = random.Random(931)
    torch.manual_seed(931)
    torch.set_num_threads(1)
    model = CharacterCNN()
    optimizer = torch.optim.AdamW(model.parameters(), lr=0.004)
    data = []
    truth = []
    for text, spans in generate():
        for m in role_candidates(text):
            a, b = m.span()
            if _is_placeholder(m[0], 4):
                continue
            positive = (a, b) in spans
            if not positive and (
                any(a < y and x < b for x, y in spans) or random_source.random() > 0.6
            ):
                continue
            data.append(encode(text, a, b))
            truth.append(float(positive))
    x = torch.tensor(data, dtype=torch.long)
    labels = torch.tensor(truth)
    print(f"Train {len(data)} candidates, {sum(truth):.0f} exact", flush=True)
    for epoch in range(6):
        for batch in torch.randperm(len(labels)).split(256):
            optimizer.zero_grad()
            loss = F.binary_cross_entropy_with_logits(model(x[batch]), labels[batch])
            loss.backward()
            optimizer.step()
        print(f"Pass {epoch + 1} done", flush=True)
    return model.eval()


def export(model, name):
    """Quantize each output channel independently. JSON contains numbers only."""
    packed = {}
    for key, w in model.state_dict().items():
        if w.ndim == 1:
            packed[key] = w.tolist()
            continue
        scale = w.abs().flatten(1).amax(1).clamp(min=1e-8) / 127
        divisor = scale.view(-1, *([1] * (w.ndim - 1)))
        packed[key] = [
            (w / divisor).round().clamp(-127, 127).to(torch.int8).tolist(),
            scale.tolist(),
        ]
    (HERE / (name + ".json")).write_text(
        json.dumps(packed, separators=(",", ":")) + "\n", encoding="utf-8"
    )


def load(name):
    """Replay exported integer weights with FP32 arithmetic on CPU."""
    model = CharacterCNN() if name == "cnn" else student()
    packed = json.loads((HERE / (name + ".json")).read_text(encoding="utf-8"))
    state = {}
    for key, w in model.state_dict().items():
        if w.ndim == 1:
            state[key] = torch.tensor(packed[key], dtype=torch.float32)
        else:
            values, scale = packed[key]
            q = torch.tensor(values, dtype=torch.int8)
            state[key] = q.float() * torch.tensor(scale, dtype=torch.float32).view(
                -1, *([1] * (w.ndim - 1))
            )
    model.load_state_dict(state)
    return model.eval()


@torch.inference_mode()
def apply(model, rows):
    return torch.cat([model(x) for x in torch.tensor(rows).split(256)]).tolist()


def stats(p, t, a, b):
    v = t[a:b]
    n = len(v)
    digits = sum(c.isdigit() for c in v)
    capitals = sum(c.isupper() for c in v)
    letters = sum(c.isalpha() for c in v)
    return [
        *p.features(t, a, b),
        min(n, 80) / 80,
        len(set(v)) / n,
        digits / n,
        capitals / n,
        letters / n,
        v.count("_") / n,
        v.count("-") / n,
        v.count(".") / n,
        v.count("/") / n,
        int(v.isalnum()),
        int(v.isdigit()),
        int(v.isidentifier()),
        int(v.isupper()),
        int(v.islower()),
    ]


def student():
    return nn.Sequential(nn.Linear(29, 32), nn.ReLU(), nn.Linear(32, 1), nn.Flatten(0))


def distill():
    teacher = load("cnn")
    wsp = Program(compile_weights())
    torch.manual_seed(27)
    rng = random.Random(27)
    student_inputs = []
    teacher_inputs = []
    targets = []
    for t, s in generate():
        for m in role_candidates(t):
            a, b = m.span()
            if _is_placeholder(m[0], 4):
                continue
            good = (a, b) in s
            if not good and (any(x < b and a < y for x, y in s) or rng.random() > 0.35):
                continue
            teacher_inputs.append(encode(t, a, b))
            student_inputs.append(stats(wsp, t, a, b))
            targets.append(float(good))
    x = torch.tensor(student_inputs, dtype=torch.float32)
    soft = torch.sigmoid(torch.tensor(apply(teacher, teacher_inputs)) / 2)
    print("Distillation rows", len(x), flush=True)
    for name, blend in [("supervised", 0), ("distilled", 0.4)]:
        torch.manual_seed(27)
        model = student()
        opt = torch.optim.AdamW(model.parameters(), lr=0.008)
        y = (1 - blend) * torch.tensor(targets) + blend * soft
        for epoch in range(14):
            for batch in torch.randperm(len(x)).split(512):
                opt.zero_grad()
                loss = nn.functional.binary_cross_entropy_with_logits(
                    model(x[batch]), y[batch]
                )
                loss.backward()
                opt.step()
        model.eval()
        export(model, name)


@torch.inference_mode()
def score(items, data, program):
    torch.set_num_threads(1)
    spans = (
        (r.text, a, b)
        for r, (_, _, pool) in zip(items, data, strict=True)
        for a, b in pool
    )
    cnn, supervised, distilled = (
        load(name) for name in ("cnn", "supervised", "distilled")
    )
    outputs = {"cnn": [], "student": [], "distilled": []}
    for batch in batched(spans, 256):
        raw = torch.tensor([encode(t, a, b) for t, a, b in batch])
        inputs = torch.tensor([stats(program, t, a, b) for t, a, b in batch])
        outputs["cnn"].extend(cnn(raw).tolist())
        outputs["student"].extend(supervised(inputs).tolist())
        outputs["distilled"].extend(distilled(inputs).tolist())
    return outputs


if __name__ == "__main__":
    export(train(), "cnn")
    distill()
