"""Deterministic partitions and cross-partition leakage checks."""
from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[2]
_ALIAS = "die02_evaluation"
if _ALIAS not in sys.modules:
    _spec = importlib.util.spec_from_file_location(
        _ALIAS,
        _ROOT / "evaluation" / "__init__.py",
        submodule_search_locations=[str(_ROOT / "evaluation")],
    )
    assert _spec is not None and _spec.loader is not None
    _package = importlib.util.module_from_spec(_spec)
    sys.modules[_ALIAS] = _package
    _spec.loader.exec_module(_package)

from die02_evaluation.contracts import EvaluationRecord, PARTITIONS
from die02_evaluation.splits import apply_partitions, assign_partition, leakage_report


def _record(
    record_id: str,
    *,
    canonical_entity: str,
    partition: str = "development",
    brand_id: str | None = None,
    campaign_id: str | None = None,
) -> EvaluationRecord:
    return EvaluationRecord(
        record_id=record_id,
        dataset_id="unit-test",
        entity_type="domain",
        entity=canonical_entity,
        canonical_entity=canonical_entity,
        source_id="unit-test",
        threat_labels=("BENIGN",),
        partition=partition,
        brand_id=brand_id,
        campaign_id=campaign_id,
    )


def test_assign_partition_is_deterministic_with_known_groups() -> None:
    assert assign_partition("g0") == "heldout"
    assert assign_partition("g2") == "development"
    assert assign_partition("g6") == "validation"
    for group in ("brand-a", "campaign-x", "bücher.de"):
        first = assign_partition(group)
        assert first in PARTITIONS
        assert all(assign_partition(group) == first for _ in range(20))
    assert assign_partition("g0", salt="other-salt") == assign_partition("g0", salt="other-salt")


def test_assign_partition_honours_custom_shares() -> None:
    for group in ("g0", "g1", "g6", "brand-a"):
        assert assign_partition(group, shares=(100, 0, 0)) == "development"
        assert assign_partition(group, shares=(0, 0, 100)) == "heldout"


def test_apply_partitions_groups_by_brand_or_campaign() -> None:
    records = [
        _record("r1", canonical_entity="one.example", brand_id="shared", campaign_id="g0"),
        _record("r2", canonical_entity="two.example", brand_id="shared", campaign_id="g2"),
    ]
    by_brand = apply_partitions(records, mode="brand")
    assert by_brand[0].partition == by_brand[1].partition
    assert by_brand[0].partition in PARTITIONS
    by_campaign = apply_partitions(records, mode="campaign")
    assert {by_campaign[0].partition, by_campaign[1].partition} == {"heldout", "development"}
    assert all(record.dataset_id == "unit-test" for record in by_campaign)


def test_leakage_report_detects_duplicate_brand_and_campaign_overlap() -> None:
    records = [
        _record("r1", canonical_entity="dup.example", partition="development",
                brand_id="brand-a", campaign_id="c1"),
        _record("r2", canonical_entity="dup.example", partition="validation",
                brand_id="brand-a", campaign_id="c1"),
        _record("r3", canonical_entity="other.example", partition="heldout",
                brand_id="brand-b", campaign_id="c2"),
    ]
    report = leakage_report(records)
    assert report["duplicate_entities_across_partitions"] == ["dup.example"]
    assert report["brands_across_partitions"] == ["brand-a"]
    assert report["campaigns_across_partitions"] == ["c1"]
    assert report["pass"] is False


def test_leakage_report_clean_partitions_pass() -> None:
    records = [
        _record("r1", canonical_entity="one.example", partition="development",
                brand_id="brand-a", campaign_id="c1"),
        _record("r2", canonical_entity="two.example", partition="validation",
                brand_id="brand-b", campaign_id="c2"),
        _record("r3", canonical_entity="three.example", partition="heldout",
                brand_id="brand-c", campaign_id="c3"),
    ]
    report = leakage_report(records)
    assert report == {
        "duplicate_entities_across_partitions": [],
        "brands_across_partitions": [],
        "campaigns_across_partitions": [],
        "pass": True,
    }
