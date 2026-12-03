import pytest

from experiments.detection.embeddings import nearest_reference, VisionEncoder


def test_unknown_reference_rejection_and_ties():
    gallery = {"brand-a": [1.0, 0.0], "brand-b": [0.0, 1.0]}
    assert nearest_reference([1.0, 0.0], gallery)["brand"] == "brand-a"
    assert nearest_reference([-1.0, -1.0], gallery)["status"] == "UNKNOWN"
    assert nearest_reference([1.0, 1.0], gallery)["status"] != "MATCH"


def test_model_integrity_checked_before_runtime_loading(tmp_path):
    path = tmp_path / "untrusted.onnx"
    path.write_bytes(b"not a model")
    with pytest.raises(ValueError, match="checksum"):
        VisionEncoder(path)
