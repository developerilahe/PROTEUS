import hashlib
import json

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from core.experimental.discovery import router
from core.experimental.detection_features import VERSION
from core.experimental.detection_inference import Detector, legitimate_association


def bundle(tmp_path):
    payload = {"version": "peep04-linear-text-v1", "analyzer": "word",
               "ngram_range": [1, 1], "vocabulary": ["verify"],
               "idf": [1.0], "coef": [2.0], "intercept": -1.0}
    raw = json.dumps(payload).encode()
    selected = {}
    for name in ("D1", "D2"):
        (tmp_path / f"{name}.json").write_bytes(raw)
        selected[name] = {"model_sha256": hashlib.sha256(raw).hexdigest(),
                          "threshold": 0.8, "calibration_coef": 1.0, "calibration_intercept": 0.0}
    selected["D4"] = {"threshold": 0.8, "calibration_coef": 1.0, "calibration_intercept": 0.0}
    data = {"feature_version": VERSION, "selected": selected,
            "fusion": {"coef": [1.0, 1.0], "intercept": 0.0}}
    raw = json.dumps(data).encode()
    (tmp_path / "bundle.json").write_bytes(raw)
    return hashlib.sha256(raw).hexdigest()


def test_missing_html_abstains_and_has_no_authorization_claim(tmp_path):
    detector = Detector(tmp_path, bundle(tmp_path))
    result = detector.detect("https://verify.test", None)
    assert result["classification"] == "ABSTAIN"
    assert result["authorization"] == "UNKNOWN"
    assert result["available_modalities"]["visual"] is False


def test_modified_artifact_fails_closed(tmp_path):
    checksum = bundle(tmp_path)
    (tmp_path / "D1.json").write_text("{}")
    with pytest.raises(ValueError, match="checksum"):
        Detector(tmp_path, checksum)


def test_official_association_never_suppresses_compromise_or_trusts_suffix_spoof():
    trusted = legitimate_association("https://login.official.test", ["official.test"])
    assert trusted["state"] == "OFFICIAL_REFERENCE_DOMAIN"
    assert trusted["alert_suppressed"] is False
    assert legitimate_association("https://official.test.attacker.test", ["official.test"])["state"] == "UNRESOLVED"


def test_detection_route_is_registered_and_production_disabled(monkeypatch):
    assert any(route.path.endswith("/detect") for route in router.routes)
    monkeypatch.setenv("PROTEUS_ENV", "production")
    monkeypatch.setenv("PROTEUS_ENABLE_EXPERIMENTAL_DISCOVERY", "1")
    monkeypatch.setenv("PROTEUS_ENABLE_EXPERIMENTAL_DETECTION", "1")
    app = FastAPI()
    app.include_router(router)
    with TestClient(app) as client:
        assert client.post("/api/experimental/discovery/detect", json={
            "url": "https://example.test", "html": "<p>Welcome</p>"}).status_code == 404
