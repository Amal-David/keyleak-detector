"""A fixed integer network for candidate roles. No gradients, fitting or example storage."""

import json
from pathlib import Path
import re
from itertools import chain

# Columns of the embedding table, specified as lists of active one-hot inputs.
CHANNELS = (
    "password passwd passphrase pwd credential credentials token secret bearer passcode psk",
    "key",
    "access api private signing encryption auth authentication security personal session service",
    "id identifier fingerprint digest name label hash checksum address username user alias version path ref reference file count size length expiry ttl metadata policy format pattern type schema status",
    "public publishable example sample sampledata demo fake dummy mock placeholder redacted masked default",
    "env environ getenv environment vault lookup read load config settings",
    "as is was set enter use paste copy type here with new temporary now using for the my to this",
    "request trace release revision build job error ticket issue case artifact account code task url link project cache",
)
# A row fires iff all specified excitatory inputs are present and inhibitors absent.
# A pair of key and its modifier covers either spelling of a compound name.
UNITS = (
    # output, required input indices, inhibitory input indices
    (4, (0, 9), (3, 4, 5, 7, 13, 14)),
    (4, (1, 2, 9), (3, 4, 5, 7, 13, 14)),
    (3, (0, 10), (3, 4, 5, 7, 13, 14)),
    (3, (8, 11), (3, 4, 5, 7, 13, 14)),
    (1, (0, 6, 12), (3, 4, 5, 7)),
    (1, (9, 12), (13, 14)),
    (-6, (3,), ()),
    (-6, (4,), ()),
    (-4, (5,), ()),
    (-3, (7,), ()),
    (-6, (13,), ()),
    (-6, (14,), ()),
)


def compile_weights():
    """A clipped ReLU fires for a conjunction when the bias is 1 minus its arity."""
    groups = [set(group.split()) for group in CHANNELS]
    vocab = sorted(set(chain.from_iterable(groups)))
    embedding = [[int(word in group) for group in groups] for word in vocab]
    hidden = [
        [int(i in exc) - int(i in inh) for i in range(15)] for _, exc, inh in UNITS
    ]
    bias = [1 - len(exc) for _, exc, _ in UNITS]
    return {
        "vocab": vocab,
        "embedding": embedding,
        "hidden": hidden,
        "bias": bias,
        "output": [w for w, _, _ in UNITS],
    }


def tokens(text):
    split = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", text)
    return re.findall(r"[a-z0-9]+", split.lower())


def dot(x, w):
    return sum(a * b for a, b in zip(x, w, strict=True))


def hidden_state(features, weights):
    return [
        min(1, max(0, dot(features, w) + b))
        for w, b in zip(weights["hidden"], weights["bias"], strict=True)
    ]


class Program:
    """Word embedding, local max pools and a hand-written integer readout."""

    def __init__(self, weights):
        self.weights = weights
        self.embedding = dict(zip(weights["vocab"], weights["embedding"], strict=True))

    def pool(self, words):
        zero = (0,) * 8
        return tuple(
            map(max, zip(zero, *(self.embedding.get(word, zero) for word in words)))
        )

    def features(self, text, a, b):
        left = text[max(0, a - 56) : a]
        right = text[b : b + 40]
        value = text[a:b]
        before = tokens(left)
        after = tokens(right)
        # Fixed receptive fields over token embeddings. Attribute words closer
        # to the value take priority over credential terminology further back.
        near = list(self.pool(before[-3:]))
        last = self.pool(before[-1:])
        far = self.pool(before[-6:])
        forward = self.pool(after[:4])
        near[3] = max(last[3], near[3] * (1 - last[0]))
        near[4] = far[4]
        near[7] = max(last[7], near[7] * (1 - last[0]) * (1 - last[1]))
        upper, lower, number, symbol = (
            any(test(c) for c in value)
            for test in (
                str.isupper,
                str.islower,
                str.isdigit,
                lambda c: not c.isalnum(),
            )
        )
        mixed = int(upper) + int(lower) + int(number) + int(symbol)
        opaque = len(value) >= 10 and mixed >= 3
        varied = len(value) >= 14 and len(set(value.lower())) >= 8
        phrase = len(value) >= 12 and 2 <= value.count(" ") <= 7
        binding = bool(re.search(r"""(?:[=:]|=>)\s*["'\x60]?$""", left))
        reference = value.startswith(("$", "/", ".")) or bool(
            re.search(r"\breference\b|\benv\b|\.\w+\(", left[-18:], re.I)
        )
        is_label = bool(re.match(r"""^["'\x60]?\s*(?:[:=]|\()""", right)) or any(
            self.pool(tokens(value))[:2]
        )
        features = near + [
            forward[0],
            int(opaque),
            int(varied or phrase),
            int(opaque and forward[6]),
            int(binding),
            int(reference),
            int(is_label),
        ]
        return features

    def __call__(self, text, a, b):
        return dot(
            hidden_state(self.features(text, a, b), self.weights),
            self.weights["output"],
        )


if __name__ == "__main__":
    path = Path(__file__).with_name("program.json")
    path.write_text(
        json.dumps(compile_weights(), separators=(",", ":")) + "\n", encoding="utf-8"
    )
