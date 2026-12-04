"""Label-independent URL/HTML/context features for Phish360 development.

Feature definitions are shared with the production experimental inference path
in ``core.experimental.detection_features`` so training and serving cannot
drift.  Target brand labels are never inputs.
"""
from __future__ import annotations

from typing import Any, Mapping

from core.experimental.detection_features import context_features, extract, numeric_features


def evidence_features(url: str, html: str | None, profiles=None) -> dict[str, Any]:
    evidence = extract(url, html)
    numeric = numeric_features(evidence)
    return {
        "evidence": evidence,
        "url_text": str(url).lower(),
        "html_text": str(evidence.get("text") or ""),
        "numeric": numeric,
        "feature_names": sorted(numeric),
    }


def context(url: str, text: str) -> dict[str, float]:
    return context_features(url, text)


def feature_matrix(rows: list[Mapping[str, Any]], names: list[str]):
    import numpy as np

    return np.asarray(
        [[float(row["numeric"].get(name, 0.0)) for name in names] for row in rows],
        dtype=np.float64,
    )
