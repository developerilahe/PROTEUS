import json
from pathlib import Path

import pytest

pytest.importorskip("pyarrow")
import pyarrow as pa
import pyarrow.parquet as pq

from experiments.peep04r_bc.dataset import inventory, iter_trainval


def _write_fixture(tmp_path, rows, ids):
    parquet = tmp_path / "trainval.parquet"
    pq.write_table(pa.Table.from_pylist(rows), parquet)
    ids_path = tmp_path / "trainval_ids.json"
    ids_path.write_text(json.dumps(ids), encoding="utf-8")
    return parquet, ids_path


def test_loader_is_label_isolated_and_streams_trainval(tmp_path, monkeypatch):
    monkeypatch.setattr("experiments.peep04r_bc.guards.EXPECTED_TRAINVAL_RECORDS", 2)
    rows = [
        {"folder_name": "P1", "Class": "phish", "brand": "santander", "URL": "https://evil.example/login",
         "full_html": "<html><body><h1>Sign in</h1><form><input type=password></form></body></html>",
         "image_path": ""},
        {"folder_name": "L1", "Class": "legit", "brand": "unknown", "URL": "https://bank.example/login",
         "full_html": "<html><body><h1>Welcome</h1></body></html>", "image_path": ""},
    ]
    parquet, ids = _write_fixture(tmp_path, rows, ["P1_santander", "L1_legitimate"])
    samples = list(iter_trainval(parquet, ids))
    assert [sample.label for sample in samples] == [1, 0]
    detector_input = samples[0].detector_input()
    assert set(detector_input.__dataclass_fields__) == {"url", "html", "screenshot_path"}
    assert not hasattr(detector_input, "label")
    assert not hasattr(detector_input, "brand")
    result = inventory(samples)
    assert result["trainval_records"] == 2
    assert result["phishing"] == 1
    assert result["legitimate"] == 1
    assert result["screenshots"] == 0


def test_loader_rejects_non_trainval_row(tmp_path, monkeypatch):
    monkeypatch.setattr("experiments.peep04r_bc.guards.EXPECTED_TRAINVAL_RECORDS", 1)
    rows = [
        {"folder_name": "P1", "Class": "phish", "brand": "santander", "URL": "https://evil.example/",
         "full_html": "<html></html>", "image_path": ""},
        {"folder_name": "T9999", "Class": "phish", "brand": "santander", "URL": "https://sealed.example/",
         "full_html": "<html></html>", "image_path": ""},
    ]
    parquet, ids = _write_fixture(tmp_path, rows, ["P1_santander"])
    with pytest.raises(Exception, match="non-trainval|sealed"):
        list(iter_trainval(parquet, ids))
