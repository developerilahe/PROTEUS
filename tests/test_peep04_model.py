import hashlib
import json

import pytest

from core.experimental.detection_model import LinearTextModel


def model_payload():
    return {"version": "peep04-linear-text-v1", "analyzer": "word",
            "ngram_range": [1, 1], "vocabulary": ["verify", "welcome"],
            "idf": [1.0, 1.0], "coef": [2.0, -2.0], "intercept": 0.0}


def test_checked_json_loading_and_expected_margin(tmp_path):
    path = tmp_path / "model.json"
    path.write_text(json.dumps(model_payload()), encoding="utf-8")
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    model = LinearTextModel.load(path, digest)
    assert model.margin("verify") == 2.0
    assert model.margin("welcome") == -2.0
    assert model.margin("unknown") == 0.0
    assert model.margin("verify welcome") == pytest.approx(0.0)
    with pytest.raises(ValueError, match="checksum"):
        LinearTextModel.load(path, "0" * 64)


def test_model_rejects_nonfinite_and_mismatched_parameters():
    with pytest.raises(ValueError):
        LinearTextModel(dict(model_payload(), coef=[float("nan"), 0.0]))
    with pytest.raises(ValueError):
        LinearTextModel(dict(model_payload(), idf=[1.0]))
    with pytest.raises(ValueError):
        LinearTextModel(dict(model_payload(), analyzer="arbitrary-code"))


def test_pickle_is_not_a_model(tmp_path):
    path = tmp_path / "model.bin"
    path.write_bytes(b"\x80\x04cos\nsystem\n")
    with pytest.raises((ValueError, UnicodeError)):
        LinearTextModel.load(path, hashlib.sha256(path.read_bytes()).hexdigest())
