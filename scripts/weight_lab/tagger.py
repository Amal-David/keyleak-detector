"""Averaged semi-Markov perceptron with one labelled state and zero-score outside arcs."""

import argparse
import bisect
from collections import Counter
import itertools
import json
from pathlib import Path
import random
import re
import zlib

RUN = re.compile(r"""[^\s"'“”‘’`<>\\\[\]{}(),:;|&?]+""")
WORDS = re.compile(r"[a-z]+")
ROLES = {
    label: group
    for group, labels in enumerate(
        (
            "secret secrets token password passwd pwd pass passphrase psk apikey apitoken clientsecret credentials credential bearer authorization pgpassword",
            "apikeys key keys auth session sign signing signin encrypt encryption hmac createhmac basic private cookie accesstoken authtoken",
            "id ids issuer count name path ref reference checksum alias format label hint hash digest version length fingerprint identifier username user public client tenant file cache scope type audience serial project rule source provider number timestamp record account ticket code trace build metadata role error policy tag profile audit owner database",
            "value content unmasked material data",
            "is to now the as for a an new was use your our this of",
            "request status expired missing failed invalid unable demo example sample mock placeholder replace redacted masked hidden unknown filtered",
            "access refresh shared personal service api webhook proxy temporary login",
        ),
        1,
    )
    for label in labels.split()
}


def roles(context):
    context = re.sub(r"([a-z])([A-Z])", r"\1 \2", context)
    return [ROLES.get(w, 0) for w in WORDS.findall(context.lower())]


def segments(text):
    for m in RUN.finditer(text):
        a, b = m.span()
        if b - a < 8:
            continue
        starts = {a}
        ends = {b}
        if text[b - 1] == ".":
            ends.add(b - 1)
        for s in re.finditer(r"=+|@", m[0]):
            if s[0] == "@":
                ends.add(a + s.start())
            elif a + s.end() < b:
                starts.add(a + s.end())
        # Limit candidate length before visiting combinations of delimiters.
        ordered = sorted(ends)
        for x in sorted(starts):
            first = bisect.bisect_left(ordered, x + 8)
            last = bisect.bisect_right(ordered, x + 160)
            for y in ordered[first:last]:
                if len(set(text[x:y])) >= 5:
                    yield x, y


def vector(text, a, b):
    v = text[a:b]
    left, right = text[max(0, a - 72) : a], text[b : b + 72]
    p = (roles(left)[::-1] + [9] * 6)[:6]
    q = (roles(right) + [9] * 6)[:6]
    bef, aft = left[-1:], right[:1]

    def edge(c):
        return (
            c
            if c and c in "=:,/&@.()[]{}|;<>$"
            else "s"
            if c.isspace()
            else "q"
            if c
            else "-"
        )

    shape = sum(
        (1 << i)
        for i, pat in enumerate(("[A-Z]", "[a-z]", "[0-9]", "[^a-zA-Z0-9]"))
        if re.search(pat, v)
    )
    n = bisect.bisect([10, 14, 20, 30, 48, 65], len(v))
    dense = len(set(v)) * 10 // len(v)
    sep = edge(bef), edge(aft)
    eq = "=" in v.rstrip("=")
    cues = []
    for side, fields in enumerate((p, q)):
        for k, j in enumerate(fields):
            if j in (1, 2, 3, 4, 6):
                cues.append((side, j, k))
    nearest = next((j for j in p if j not in (5, 7)), 9)
    fs = [
        1,
        shape,
        n,
        dense,
        sep,
        sep[0],
        sep[1],
        eq,
        "@" in v,
        "/" in v,
        v.isalpha(),
        v.isdigit(),
        bool(re.fullmatch("[a-fA-F0-9]+", v)),
        v.startswith(("$", "/", "%", "#")),
        v.endswith("."),
        p[0],
        p[1],
        q[0],
        p[:2],
        q[:2],
        nearest,
        (p[0], sep[0]),
        (p[0], shape),
        (p[0], n),
        (q[0], shape),
        (p[0], eq),
        (shape, n),
        (nearest, shape),
        (nearest, n),
        (p[0], q[0]),
        (p[0], sep[1]),
        (p[0], "/" in v),
        (p[0], "@" in v),
    ]
    return [zlib.crc32(str(x).encode()) for x in itertools.chain(enumerate(fs), cues)]


def graph(text, blocked=()):
    arcs = []
    ends = []
    for a, b in sorted(segments(text), key=lambda iv: iv[1]):
        if any(a < y and x < b for x, y in blocked):
            continue
        arcs.append((a, b, bisect.bisect_right(ends, a), vector(text, a, b)))
        ends.append(b)
    return arcs


def arc_scores(arcs, weights):
    return [(prev, sum(weights.get(k, 0) for k in f)) for _, _, prev, f in arcs]


def decode(scores, penalty=0):
    # Track backpointers rather than copying the entire prefix on each step.
    best = [0]
    trace = []
    for prev, value in scores:
        score = best[prev] + value - penalty
        trace.append(prev if score > best[-1] else None)
        best.append(max(best[-1], score))
    chosen = set()
    i = len(trace)
    while i:
        prev = trace[i - 1]
        if prev is None:
            i -= 1
        else:
            chosen.add(i - 1)
            i = prev
    return chosen


def train(path):
    from scripts.train_context_model import generate, rows, contrast_pairs

    data = []
    for src in [generate(), contrast_pairs(set())] + [
        rows(path, k) for k in ("secrets_in_context", "llm_lookalikes", "qwen3_train")
    ]:
        count = total = 0
        for t, s in src:
            g = graph(t)
            truth = {i for i, arc in enumerate(g) if arc[:2] in s}
            count += len(truth)
            total += len(s)
            if g:
                data.append((g, truth))
        print("proposed", count, "of", total, flush=True)
    rng = random.Random(77)
    w, acc = Counter(), Counter()
    step = 0
    for _ in range(6):
        rng.shuffle(data)
        for arcs, gold in data:
            step += 1
            pred = decode(arc_scores(arcs, w))
            for i in sorted(gold ^ pred):
                d = 1 if i in gold else -1
                for k in arcs[i][-1]:
                    w[k] += d
                    acc[k] -= step * d
    model = {k: round(v + acc[k] / step, 3) for k, v in w.items()}
    raw = json.dumps(model, separators=(",", ":")).encode()
    print(
        "model features, bytes, compressed bytes",
        len(model),
        len(raw),
        len(zlib.compress(raw)),
    )
    Path(__file__).with_name("tagger.json").write_bytes(raw)
    return model


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "data", type=Path, help="Directory with the three pinned training splits"
    )
    train(parser.parse_args().data)
