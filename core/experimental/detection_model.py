"""Experimental numeric JSON inference without pickle or a training runtime."""
from __future__ import annotations

import hashlib
import json
import math
import re
from collections import Counter
from pathlib import Path

MAX_MODEL_BYTES = 20_000_000


class LinearTextModel:
    def __init__(self, data: dict):
        if data.get("version") != "peep04-linear-text-v1":
            raise ValueError("unsupported model version")
        if data.get("analyzer") not in ("char", "word"):
            raise ValueError("unsupported analyzer")
        vocab = data.get("vocabulary")
        if not isinstance(vocab, list) or not 1 <= len(vocab) <= 100_000:
            raise ValueError("invalid vocabulary")
        if any(not isinstance(v, str) or len(v) > 1024 for v in vocab) or len(set(vocab)) != len(vocab):
            raise ValueError("invalid vocabulary entries")
        for name in ("idf", "coef"):
            values = data.get(name)
            if not isinstance(values, list) or len(values) != len(vocab):
                raise ValueError("invalid parameter dimensions")
            if any(type(v) not in (int, float) or not math.isfinite(v) for v in values):
                raise ValueError("invalid parameter values")
        if any(v <= 0 for v in data["idf"]):
            raise ValueError("invalid idf")
        bounds = data.get("ngram_range")
        if not isinstance(bounds, list) or len(bounds) != 2 or any(type(v) is not int for v in bounds):
            raise ValueError("invalid ngram bounds")
        if not 1 <= bounds[0] <= bounds[1] <= 5:
            raise ValueError("invalid ngram bounds")
        if type(data.get("intercept")) not in (int, float) or not math.isfinite(data["intercept"]):
            raise ValueError("invalid intercept")
        self.data = data
        self.vocabulary = {value: i for i, value in enumerate(vocab)}

    @classmethod
    def load(cls, path: Path, expected_sha256: str):
        if path.stat().st_size > MAX_MODEL_BYTES:
            raise ValueError("oversize model")
        raw = path.read_bytes()
        if hashlib.sha256(raw).hexdigest() != expected_sha256:
            raise ValueError("model checksum mismatch")
        return cls(json.loads(raw))

    def margin(self, text: str) -> float:
        if not isinstance(text, str) or len(text) > 100_000:
            raise ValueError("oversize model input")
        text = text.lower()
        analyzer = self.data["analyzer"]
        sequence = re.sub(r"\s\s+", " ", text) if analyzer == "char" else re.findall(r"(?u)\b\w\w+\b", text)
        counts = Counter()
        for size in range(self.data["ngram_range"][0], self.data["ngram_range"][1] + 1):
            for i in range(len(sequence) - size + 1):
                token = sequence[i:i + size] if analyzer == "char" else " ".join(sequence[i:i + size])
                index = self.vocabulary.get(token)
                if index is not None:
                    counts[index] += 1
        weighted = {i: (1 + math.log(n)) * self.data["idf"][i] for i, n in counts.items()}
        norm = math.sqrt(sum(v * v for v in weighted.values()))
        return self.data["intercept"] + (
            sum(v * self.data["coef"][i] for i, v in weighted.items()) / norm if norm else 0.0)


def export_linear(vectorizer, estimator) -> dict:
    """Export only plain parameters from a locally fitted linear estimator."""
    payload = {
        "version": "peep04-linear-text-v1",
        "analyzer": vectorizer.analyzer,
        "ngram_range": list(vectorizer.ngram_range),
        "vocabulary": vectorizer.get_feature_names_out().tolist(),
        "idf": vectorizer.idf_.tolist(),
        "coef": estimator.coef_[0].tolist(),
        "intercept": float(estimator.intercept_[0]),
    }
    LinearTextModel(payload)
    return payload
