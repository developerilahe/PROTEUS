import sys
from pathlib import Path
import pytest
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from evaluation.generation_benchmark import partition_records, load_partition, load_broad_records


def test_domain_and_brand_components_remain_together():
    rows = [
        {"id": "1", "hostname": "a.example.co.uk", "brand": "alpha", "label": "phish"},
        {"id": "2", "hostname": "b.example.co.uk", "brand": "bravo", "label": "phish"},
        {"id": "3", "hostname": "another.org", "brand": "bravo", "label": "phish"},
    ]
    first = partition_records(rows)
    assert first == partition_records(list(reversed(rows)))
    assert len({r["partition"] for r in first[0]}) == 1
    assert first[1]["domain_overlap"] == first[1]["brand_overlap"] == 0


def test_invalid_identity_and_conflicting_labels_reconcile():
    rows = [{"id": "1", "hostname": "bad_host.com", "brand": "alpha", "label": "phish"},
            {"id": "2", "hostname": "example.org", "brand": "alpha", "label": "phish"},
            {"id": "3", "hostname": "example.org", "brand": "alpha", "label": "benign"}]
    selected, report = partition_records(rows)
    assert selected == []
    assert sum(report["excluded"].values()) == 3


@pytest.mark.parametrize("name", ["acceptance.json", "die16b2-phreshphish-test-001.parquet",
                                 "die16b2-phreshphish-test-002.parquet"])
def test_sealed_partition_rejected_before_file_access(tmp_path, name):
    with pytest.raises(ValueError, match="sealed"):
        load_partition(tmp_path / name, {})
    with pytest.raises(ValueError, match="sealed"):
        load_broad_records(tmp_path / name, "unused")
