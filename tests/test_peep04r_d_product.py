import hashlib
import os
from pathlib import Path

import pytest

from core.experimental.detection_inference import Detector

MODEL_DIR = Path(os.environ.get(
    "PROTEUS_PEEP04_MODEL_DIR",
    r"C:\Users\hm\AppData\Local\Temp\opencode\phish360_work\dev\models",
))
MODEL_SHA = os.environ.get(
    "PROTEUS_PEEP04_MODEL_SHA256",
    "b33b6a62402c158e7ec234cee871707b75a52f0bd806bf0109037df63396a4fb",
)

pytestmark = pytest.mark.skipif(
    not (MODEL_DIR / "bundle.json").exists(),
    reason="external frozen PEEP-04R-B/C model bundle not available",
)


def test_frozen_detector_interface_and_missing_modality():
    digest = hashlib.sha256((MODEL_DIR / "bundle.json").read_bytes()).hexdigest()
    assert digest == MODEL_SHA
    detector = Detector(MODEL_DIR, MODEL_SHA)
    result = detector.detect(
        "https://login.example.test/",
        "<html><body><h1>Sign in</h1><form><input type=password></form></body></html>",
    )
    assert result["detector_version"].startswith("peep04r-bc-v1:")
    assert result["available_modalities"]["url"] is True
    assert result["available_modalities"]["html"] is True
    assert result["available_modalities"]["contextual"] is True
    assert result["available_modalities"]["visual"] is False
    assert len(result["evidence_reference"]) == 64
    assert result["modality_scores"]["D1"] is not None
    assert result["modality_scores"]["D2"] is not None
    missing = detector.detect("https://login.example.test/", None)
    assert missing["available_modalities"]["html"] is False
    assert missing["classification"] in {"PHISH", "ABSTAIN", "BENIGN"}
    assert any("URL-only fallback" in warning for warning in missing["missing_evidence_warnings"])
