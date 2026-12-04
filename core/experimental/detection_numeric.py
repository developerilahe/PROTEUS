"""Validated JSON numeric logistic inference (no pickle, no training runtime)."""
from __future__ import annotations

import hashlib
import json
import math
from pathlib import Path
from typing import Any, Mapping

MAX_MODEL_BYTES = 2_000_000


class NumericLogisticModel:
    def __init__(self, data: dict[str, Any]):
        if data.get("version") != "peep04-numeric-logistic-v1":
            raise ValueError("unsupported numeric model version")
        names = data.get("feature_names")
        if not isinstance(names, list) or not 1 <= len(names) <= 512:
            raise ValueError("invalid numeric feature names")
        if any(not isinstance(name, str) or len(name) > 128 for name in names):
            raise ValueError("invalid numeric feature name")
        if len(set(names)) != len(names):
            raise ValueError("duplicate numeric feature name")
        for key in ("means", "scales", "coef"):
            values = data.get(key)
            if not isinstance(values, list) or len(values) != len(names):
                raise ValueError(f"invalid {key} dimensions")
            if any(type(value) not in (int, float) or not math.isfinite(value) for value in values):
                raise ValueError(f"invalid {key} values")
        if any(value <= 0 for value in data["scales"]):
            raise ValueError("invalid scales")
        if type(data.get("intercept")) not in (int, float) or not math.isfinite(data["intercept"]):
            raise ValueError("invalid intercept")
        if type(data.get("threshold")) not in (int, float) or not 0 <= data["threshold"] <= 1:
            raise ValueError("invalid threshold")
        for key in ("calibration_coef", "calibration_intercept"):
            if type(data.get(key)) not in (int, float) or not math.isfinite(data[key]):
                raise ValueError(f"invalid {key}")
        self.data = data
        self.feature_names = list(names)

    @classmethod
    def load(cls, path: Path, expected_sha256: str):
        if path.stat().st_size > MAX_MODEL_BYTES:
            raise ValueError("oversize numeric model")
        raw = path.read_bytes()
        if hashlib.sha256(raw).hexdigest() != expected_sha256:
            raise ValueError("numeric model checksum mismatch")
        return cls(json.loads(raw))

    def margin(self, features: Mapping[str, float]) -> float:
        total = float(self.data["intercept"])
        for name, mean, scale, coef in zip(
            self.feature_names, self.data["means"], self.data["scales"], self.data["coef"],
            strict=True,
        ):
            value = float(features.get(name, 0.0))
            if not math.isfinite(value):
                raise ValueError("invalid numeric feature value")
            total += coef * ((value - mean) / scale)
        return total

    def score(self, features: Mapping[str, float]) -> float:
        margin = self.margin(features)
        return 1 / (1 + math.exp(-max(-700, min(700,
            self.data["calibration_coef"] * margin + self.data["calibration_intercept"]))))


def export_numeric(
    scaler: Any, estimator: Any, feature_names: list[str], *, threshold: float,
    calibration_coef: float = 1.0, calibration_intercept: float = 0.0,
) -> dict[str, Any]:
    """Export only plain parameters from a fitted StandardScaler + linear estimator."""
    payload = {
        "version": "peep04-numeric-logistic-v1",
        "feature_names": list(feature_names),
        "means": scaler.mean_.tolist(),
        "scales": scaler.scale_.tolist(),
        "coef": estimator.coef_[0].tolist(),
        "intercept": float(estimator.intercept_[0]),
        "threshold": float(threshold),
        "calibration_coef": float(calibration_coef),
        "calibration_intercept": float(calibration_intercept),
    }
    NumericLogisticModel(payload)
    return payload
