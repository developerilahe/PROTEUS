import hashlib
import json

import pytest

pytest.importorskip("numpy")
pytest.importorskip("sklearn")
import numpy as np
from sklearn.linear_model import LogisticRegression
from sklearn.preprocessing import StandardScaler

from core.experimental.detection_numeric import NumericLogisticModel, export_numeric


def _fitted():
    x = np.asarray([[0.0, 1.0], [1.0, 0.0], [0.2, 0.8], [0.8, 0.2]])
    y = np.asarray([0, 1, 0, 1])
    scaler = StandardScaler().fit(x)
    model = LogisticRegression(C=1.0, max_iter=500).fit(scaler.transform(x), y)
    return scaler, model


def test_numeric_model_export_roundtrip(tmp_path):
    scaler, model = _fitted()
    payload = export_numeric(
        scaler, model, ["a", "b"], threshold=0.5,
        calibration_coef=1.0, calibration_intercept=0.0,
    )
    path = tmp_path / "D3.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    loaded = NumericLogisticModel.load(path, digest)
    features = {"a": 0.2, "b": 0.8}
    assert loaded.margin(features) == pytest.approx(
        float(model.decision_function(scaler.transform([[0.2, 0.8]]))[0]), abs=1e-12
    )
    assert 0.0 <= loaded.score(features) <= 1.0


def test_numeric_model_rejects_checksum_and_bad_parameters(tmp_path):
    scaler, model = _fitted()
    payload = export_numeric(scaler, model, ["a", "b"], threshold=0.5)
    path = tmp_path / "D3.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    with pytest.raises(ValueError):
        NumericLogisticModel.load(path, "0" * 64)
    payload["scales"][0] = 0
    with pytest.raises(ValueError):
        NumericLogisticModel(payload)
