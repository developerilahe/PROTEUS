"""Opt-in configuration for the local visual intelligence engine (DIE-08).

Every method is disabled by default. Enabling a method permits a computation;
it never permits a guessed score. Missing inputs, missing reference assets and
rejected inputs produce explicit non-OBSERVED statuses with ``similarity=None``.

The ``*_enabled`` aliases and ``from_env`` seam are retained for application
callers that only set feature switches; bounds are always enforced regardless
of how the config was constructed.
"""
from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass, fields
from typing import Mapping

FLAG_ENV_NAMES: tuple[tuple[str, str], ...] = (
    ("screenshot_hash", "PROTEUS_VISUAL_SCREENSHOT_HASH"),
    ("structural", "PROTEUS_VISUAL_STRUCTURAL_SIMILARITY"),
    ("logo", "PROTEUS_VISUAL_LOGO"),
    ("favicon", "PROTEUS_VISUAL_FAVICON"),
    ("ocr", "PROTEUS_VISUAL_OCR"),
    ("dom_similarity", "PROTEUS_VISUAL_DOM_COMPARISON"),
    ("behavioral", "PROTEUS_VISUAL_BEHAVIORAL_ANALYSIS"),
)
_TRUE_VALUES = frozenset({"1", "true", "yes", "on"})


def _flag(environ: Mapping[str, str], name: str) -> bool:
    return str(environ.get(name, "")).strip().lower() in _TRUE_VALUES


@dataclass(frozen=True)
class VisualConfig:
    """Bounds and opt-in switches for :class:`core.visual.analyzer.VisualAnalyzer`.

    Bounds are enforced before decoding or scanning untrusted input.
    ``max_pixels`` supplements (and never disables) Pillow's own
    ``MAX_IMAGE_PIXELS`` guard.
    """

    screenshot_hash: bool = False
    structural: bool = False
    logo: bool = False
    favicon: bool = False
    ocr: bool = False
    dom_similarity: bool = False
    behavioral: bool = False

    max_image_bytes: int = 8 * 1024 * 1024
    max_pixels: int = 16_000_000
    max_dimension: int = 8_192
    max_ocr_chars: int = 2_000
    max_dom_bytes: int = 256 * 1024

    def __post_init__(self) -> None:
        for field in fields(self):
            value = getattr(self, field.name)
            if isinstance(value, bool):
                continue
            if not isinstance(value, int) or isinstance(value, bool) or value <= 0:
                raise ValueError(f"{field.name} must be a positive integer")

    @property
    def fingerprint(self) -> str:
        """Deterministic digest of the full configuration for result lineage."""
        payload = "|".join(
            f"{field.name}={getattr(self, field.name)}"
            for field in sorted(fields(self), key=lambda item: item.name)
        )
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()

    @classmethod
    def from_env(cls, environ: Mapping[str, str] | None = None) -> "VisualConfig":
        env = os.environ if environ is None else environ
        return cls(**{name: _flag(env, env_name) for name, env_name in FLAG_ENV_NAMES})

    def to_dict(self) -> dict[str, bool]:
        """Flat boolean snapshot for compatibility with visual evidence schemas."""
        return {
            "screenshot_hash_enabled": self.screenshot_hash,
            "structural_similarity_enabled": self.structural,
            "logo_comparison_enabled": self.logo,
            "favicon_comparison_enabled": self.favicon,
            "ocr_enabled": self.ocr,
            "dom_comparison_enabled": self.dom_similarity,
            "behavioral_analysis_enabled": self.behavioral,
        }

    @property
    def screenshot_hash_enabled(self) -> bool:
        return self.screenshot_hash

    @property
    def structural_similarity_enabled(self) -> bool:
        return self.structural

    @property
    def logo_comparison_enabled(self) -> bool:
        return self.logo

    @property
    def favicon_comparison_enabled(self) -> bool:
        return self.favicon

    @property
    def ocr_enabled(self) -> bool:
        return self.ocr

    @property
    def dom_comparison_enabled(self) -> bool:
        return self.dom_similarity

    @property
    def behavioral_analysis_enabled(self) -> bool:
        return self.behavioral


METHOD_FLAGS: tuple[str, ...] = (
    "screenshot_hash",
    "structural",
    "logo",
    "favicon",
    "ocr",
    "dom_similarity",
    "behavioral",
)
