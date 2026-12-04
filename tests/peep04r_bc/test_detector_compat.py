import hashlib
import json

import pytest

pytest.importorskip("numpy")
pytest.importorskip("sklearn")
import numpy as np
from sklearn.linear_model import LogisticRegression
from sklearn.preprocessing import StandardScaler

from core.experimental.detection_features import VERSION
from core.experimental.detection_inference import Detector
from core.experimental.detection_numeric import export_numeric


def _linear(analyzer, vocabulary, coef, intercept=0.0):
    return {
        "version": "peep04-linear-text-v1",
        "analyzer": analyzer,
        "ngram_range": [1, 1],
        "vocabulary": vocabulary,
        "idf": [1.0] * len(vocabulary),
        "coef": coef,
        "intercept": intercept,
    }


def _write_bundle(root, *, with_d3=False):
    (root / "D1.json").write_text(json.dumps(_linear("word", ["evil", "bank"], [2.0, -2.0])), encoding="utf-8")
    (root / "D2.json").write_text(json.dumps(_linear("word", ["login", "welcome"], [2.0, -2.0])), encoding="utf-8")
    selected = {
        "D1": {"threshold": 0.5, "calibration_coef": 1.0, "calibration_intercept": 0.0,
               "model_sha256": hashlib.sha256((root / "D1.json").read_bytes()).hexdigest()},
        "D2": {"threshold": 0.5, "calibration_coef": 1.0, "calibration_intercept": 0.0,
               "model_sha256": hashlib.sha256((root / "D2.json").read_bytes()).hexdigest()},
        "D4": {"threshold": 0.5, "calibration_coef": 1.0, "calibration_intercept": 0.0},
    }
    modalities = ["D1", "D2"]
    if with_d3:
        x = np.asarray([[0.0, 0.0], [1.0, 1.0], [0.0, 1.0], [1.0, 0.0]])
        y = np.asarray([0, 1, 0, 1])
        scaler = StandardScaler().fit(x)
        model = LogisticRegression(C=1.0, max_iter=500).fit(scaler.transform(x), y)
        payload = export_numeric(scaler, model, ["url_term_login", "html_password_inputs"], threshold=0.5)
        (root / "D3.json").write_text(json.dumps(payload), encoding="utf-8")
        selected["D3"] = {
            "threshold": 0.5, "calibration_coef": 1.0, "calibration_intercept": 0.0,
            "model_sha256": hashlib.sha256((root / "D3.json").read_bytes()).hexdigest(),
        }
        modalities.append("D3")
    bundle = {
        "version": "synthetic-test",
        "feature_version": VERSION,
        "selected": selected,
        "fusion": {"version": "test", "coef": [1.0] * len(modalities), "intercept": 0.0},
    }
    (root / "bundle.json").write_text(json.dumps(bundle), encoding="utf-8")
    return hashlib.sha256((root / "bundle.json").read_bytes()).hexdigest()


def test_existing_two_modality_bundle_still_loads(tmp_path):
    digest = _write_bundle(tmp_path)
    detector = Detector(tmp_path, digest)
    result = detector.detect("https://evil.example/login", "<html><body>login</body></html>")
    assert result["classification"] in {"PHISH", "ABSTAIN", "BENIGN"}
    assert result["available_modalities"]["contextual"] is False


def test_optional_three_modality_bundle_loads(tmp_path):
    digest = _write_bundle(tmp_path, with_d3=True)
    detector = Detector(tmp_path, digest)
    result = detector.detect("https://evil.example/login", "<html><body>login</body></html>")
    assert result["available_modalities"]["contextual"] is True
    assert "D3" in result["modality_scores"]
    missing = detector.detect("https://evil.example/login", None)
    assert missing["available_modalities"]["html"] is False
    assert missing["classification"] in {"PHISH", "ABSTAIN", "BENIGN"}
