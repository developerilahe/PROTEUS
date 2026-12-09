"""Unit tests for the approved PhreshPhish JSONL conversion (DDI-02B.1)."""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from evaluation.phreshphish import PhreshPhishConversionError, convert_parquet


def _row(**overrides):
    row = {
        "sha256": "a" * 64,
        "url": "https://example.test/login",
        "label": "phish",
        "target": "example",
        "date": "2025-01-02",
        "lang": "en",
        "lang_score": 0.99,
        "html": "<script>ignored()</script>",
    }
    row.update(overrides)
    return row


def test_conversion_preserves_fields_and_excludes_html(tmp_path):
    records = [_row(), _row(sha256="b" * 64, url="https://legit.test/", label="benign", target="")]
    meta = convert_parquet(
        tmp_path / "source.parquet",
        tmp_path / "out.jsonl",
        tmp_path / "meta.json",
        rows=records,
    )
    lines = [json.loads(line) for line in (tmp_path / "out.jsonl").read_text().splitlines()]
    assert len(lines) == 2
    assert set(lines[0]) == {"sha256", "url", "label", "target", "date", "lang", "lang_score"}
    assert "html" not in lines[0]
    assert meta["record_count"] == 2
    assert meta["label_distribution"] == {"benign": 1, "phish": 1}
    assert meta["partition"] == "test"
    assert meta["output_sha256"]


def test_invalid_label_is_rejected(tmp_path):
    with pytest.raises(PhreshPhishConversionError):
        convert_parquet(
            tmp_path / "source.parquet",
            tmp_path / "out.jsonl",
            tmp_path / "meta.json",
            rows=[_row(label="malware")],
        )


def test_missing_field_is_rejected(tmp_path):
    row = _row()
    del row["target"]
    with pytest.raises(PhreshPhishConversionError):
        convert_parquet(
            tmp_path / "source.parquet",
            tmp_path / "out.jsonl",
            tmp_path / "meta.json",
            rows=[row],
        )
