"""Optional OCR seam.

No Tesseract (or other OCR binary) dependency is selected here: OCR engines
require an external native binary, carry licence/model-weight obligations, and
make CI portability and reproducible builds materially worse. The default is
therefore an explicit UNAVAILABLE engine. A real deployment may inject its own
:class:`OcrEngine`; the bounded fake exists only for controlled tests.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Protocol

from PIL import Image

UNAVAILABLE = "UNAVAILABLE"
OBSERVED = "OBSERVED"


@dataclass(frozen=True)
class OcrResult:
    """OCR outcome; ``text`` is untrusted data and is never interpreted."""

    status: str
    text: str | None = None
    chars: int = 0
    algorithm: str = "none"
    version: str = "0"
    detail: str = ""


class OcrEngine(Protocol):
    """Minimal injectable OCR interface."""

    algorithm: str
    version: str

    def extract(self, image: Image.Image, max_chars: int) -> OcrResult: ...


class UnavailableOcrEngine:
    """Default engine: reports absence instead of inventing text or a score."""

    algorithm = "none"
    version = "1"

    def extract(self, image: Image.Image, max_chars: int) -> OcrResult:
        return OcrResult(
            status=UNAVAILABLE,
            text=None,
            chars=0,
            algorithm=self.algorithm,
            version=self.version,
            detail="No OCR backend configured; text was not collected",
        )


class BoundedFakeOcrEngine:
    """Test-only engine returning fixed text under a hard call budget.

    It performs no image analysis. Text is whitespace-normalised, truncated to
    ``max_chars``, and the engine stops after ``max_calls`` extractions so a test
    cannot accidentally use it as a production recognition source.
    """

    algorithm = "bounded-fake-ocr"
    version = "1"

    def __init__(self, text: str, *, max_calls: int = 1) -> None:
        if not isinstance(text, str):
            raise TypeError("text must be a string")
        if isinstance(max_calls, bool) or not isinstance(max_calls, int) or max_calls < 1:
            raise ValueError("max_calls must be a positive integer")
        self._text = text
        self._max_calls = max_calls
        self.calls = 0

    def extract(self, image: Image.Image, max_chars: int) -> OcrResult:
        if isinstance(max_chars, bool) or not isinstance(max_chars, int) or max_chars < 1:
            raise ValueError("max_chars must be a positive integer")
        if self.calls >= self._max_calls:
            return OcrResult(
                status=UNAVAILABLE,
                algorithm=self.algorithm,
                version=self.version,
                detail="Test OCR call budget exhausted",
            )
        self.calls += 1
        normalized = re.sub(r"\s+", " ", self._text).strip()[:max_chars]
        if not normalized:
            return OcrResult(
                status=UNAVAILABLE,
                algorithm=self.algorithm,
                version=self.version,
                detail="No recognisable text returned",
            )
        return OcrResult(
            status=OBSERVED,
            text=normalized,
            chars=len(normalized),
            algorithm=self.algorithm,
            version=self.version,
            detail="Test-only fixed text; not a recognition result",
        )
