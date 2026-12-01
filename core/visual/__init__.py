"""Local, opt-in visual intelligence engine (DIE-08).

No live network, no external providers, no database, no production scoring
changes. Import the public names from here; every method is off by default.
"""
from __future__ import annotations

from .analyzer import ALGORITHMS, MethodResult, VisualAnalysis, VisualAnalyzer
from .config import METHOD_FLAGS, VisualConfig
from .dom import (
    DestinationFeatures,
    FormFeatures,
    destination_features,
    dom_signature,
    form_features,
)
from .hashing import (
    ahash,
    dhash,
    format_hash,
    hamming,
    normalized_similarity,
    parse_hash,
    phash,
)
from .ocr import (
    UNAVAILABLE,
    BoundedFakeOcrEngine,
    OcrEngine,
    OcrResult,
    UnavailableOcrEngine,
)
from .reference import ReferenceProfile, ReferenceRegistry, normalize_domain

__all__ = [
    "ALGORITHMS",
    "METHOD_FLAGS",
    "MethodResult",
    "VisualAnalysis",
    "VisualAnalyzer",
    "VisualConfig",
    "DestinationFeatures",
    "FormFeatures",
    "destination_features",
    "dom_signature",
    "form_features",
    "ahash",
    "dhash",
    "format_hash",
    "hamming",
    "normalized_similarity",
    "parse_hash",
    "phash",
    "UNAVAILABLE",
    "BoundedFakeOcrEngine",
    "OcrEngine",
    "OcrResult",
    "UnavailableOcrEngine",
    "ReferenceProfile",
    "ReferenceRegistry",
    "normalize_domain",
]
