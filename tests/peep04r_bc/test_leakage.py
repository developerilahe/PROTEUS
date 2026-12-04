import json
from pathlib import Path

from experiments.peep04r_bc.leakage import apply_exclusions, audit


def _rows():
    return [
        {"sample_id": "a", "domain": "one.example", "html_hash": "h1", "label": 1, "url": "https://one.example/"},
        {"sample_id": "b", "domain": "two.example", "html_hash": "h2", "label": 0, "url": "https://two.example/"},
        {"sample_id": "a", "domain": "one.example", "html_hash": "h1", "label": 1, "url": "https://one.example/"},
    ]


def test_audit_detects_duplicates_and_previous_overlap(tmp_path):
    previous = tmp_path / "previous.json"
    previous.write_text(json.dumps({"membership": [
        {"sample_id": "b", "group": "g2", "partition": "training"},
    ]}), encoding="utf-8")
    rows = _rows()
    groups = ["g1", "g2", "g1"]
    partitions = ["training", "validation", "calibration"]
    result = audit(rows, groups, partitions, previous_manifest=previous)
    assert result["exact_url_duplicate_records"] == 1
    assert result["exact_html_duplicate_records"] == 1
    assert result["previous_development_sample_id_overlap"] == 1
    assert result["excluded_sample_ids"] == ["b"]
    assert result["cross_partition_group_overlap"] == 1
    excluded = apply_exclusions(
        [row["sample_id"] for row in rows], groups, partitions, result,
    )
    assert excluded == ["training", "excluded", "calibration"]
