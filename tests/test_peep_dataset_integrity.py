"""PEEP-01: dataset integrity checks (offline, no network)."""
from __future__ import annotations

import csv
import hashlib
import json
import pytest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DATA = Path("C:/Users/hm/AppData/Local/Temp/opencode/die16b2-phreshphish-meta.csv")
PARQUET = Path("C:/Users/hm/AppData/Local/Temp/opencode/die16b2-phreshphish-test-000.parquet")


def test_phreshphish_csv_integrity():
    if not DATA.exists():
        pytest.skip("PhreshPhish CSV not available in this environment")
    rows = list(csv.DictReader(open(DATA, encoding="utf-8")))
    assert len(rows) == 1000
    assert all(r["label"] in ("phish", "benign") for r in rows)
    assert all(r["url"] and "." in r["url"] for r in rows)
    # no duplicate urls
    urls = [r["url"] for r in rows]
    assert len(urls) == len(set(urls)), "duplicate URLs detected"
    # target field is metadata, not a prediction input
    assert "target" in rows[0]


def test_phreshphish_parquet_hash():
    if not PARQUET.exists():
        pytest.skip("PhreshPhish parquet not available in this environment")
    import hashlib
    h = hashlib.sha256(PARQUET.read_bytes()).hexdigest()
    assert h == "9ae7908b64cc75669e4be4cbd0fec884ac2b3f4984211eacfbf013a2ada12851"


def test_peep_documents_exist():
    peep = ROOT / "docs" / "peep"
    assert (peep / "README.md").is_file()
    assert (peep / "PEEP_MASTER_ROADMAP.md").is_file()
    assert (peep / "PEEP_EVALUATION_PROTOCOL.md").is_file()
    assert (peep / "PEEP_ACCEPTANCE_CRITERIA.md").is_file()
    assert (peep / "PEEP_DATASET_REGISTRY.md").is_file()
    assert (peep / "PEEP_PROGRESS_REGISTER.md").is_file()
    assert (peep / "PEEP_BLOCKER_REGISTER.md").is_file()
    assert (peep / "PEEP_DECISION_LOG.md").is_file()
    assert (peep / "reports" / "PEEP_01_BENCHMARK_CONSTRUCTION_REPORT.md").is_file()
