"""Pinned synthetic benchmarks. Read data only, never import dataset code."""

import json
from hashlib import sha256
from io import BytesIO


DIGESTS = {
    "tamarillo": "5b60802dbe64eb0f2a4cee69aa417f5d3b9d26a2b734cedb826a7328550a931a",
    "weio": "957f52bd91671e277a60efc9fdddc1c2db37c199ba14448892878b7c2789ad85",
    "javad": "0f35199c2ab6c0ef194756d54ff8a40de56fc0e91426baaf177845825c13f665",
}
FILE_DIGEST = "8fdba880df32ba108834a419d78d4f3822acc8d641abeb3fee0f84cf24676fff"
SECRET_LABELS = {"API_KEY", "AUTH_TOKEN", "PASSWORD", "DATABASE_URI", "PRIVATE_KEY"}


def documents(name, path):
    """Yield (group, text, positive, character ranges). Javad labels only files."""
    raw = path.read_bytes()
    if sha256(raw).hexdigest() != DIGESTS[name]:
        raise ValueError("Unexpected synthetic benchmark revision")
    if name == "javad":
        # Verify all bytes before handing any index to a scanner. The manifest
        # digest pins both the relative paths and their order.
        root = path.parent.resolve()
        rows = json.loads(raw)["files"]
        samples = []
        for row in rows:
            target = (root / row["path"]).resolve()
            target.relative_to(root)
            samples.append(target.read_bytes())
        if sha256(b"".join(sha256(data).digest() for data in samples)).hexdigest() != FILE_DIGEST:
            raise ValueError("Unexpected synthetic file contents")
        for row, data in zip(rows, samples):
            yield row["label"], data.decode("utf-8"), row["label"] == "secret", ()
        return

    for line in BytesIO(raw):
        row = json.loads(line)
        if name == "tamarillo":
            spans = [s for s in row["spans"] if s["label"] in SECRET_LABELS]
            if not spans and row["spans"]:
                continue  # PII-only records have no role in the secret task.
            group = row["domain"] if spans else "hard_negative"
        else:
            group = row["category"]
            if group not in {"api_key", "bearer_token", "pem_private_key", "benign"}:
                continue
            spans = row["spans"]
        yield group, row["text"], bool(spans), tuple((s["start"], s["end"]) for s in spans)
