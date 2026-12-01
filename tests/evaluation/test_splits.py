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

import pytest

from die02_evaluation.contracts import EvaluationRecord, PARTITIONS
from die02_evaluation.splits import (
    apply_partitions,
    assign_partition,
    leakage_report,
    leakage_report_v2,
)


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


# ---------------------------------------------------------------------------
# DIE-03 campaign leakage enforcement (additive).
# ---------------------------------------------------------------------------
def test_campaign_only_overlap_now_fails_overall_leakage_report() -> None:
    records = [
        _record("r1", canonical_entity="one.example", partition="development",
                brand_id="brand-a", campaign_id="shared-campaign"),
        _record("r2", canonical_entity="two.example", partition="validation",
                brand_id="brand-b", campaign_id="shared-campaign"),
    ]
    report = leakage_report(records)
    assert report["duplicate_entities_across_partitions"] == []
    assert report["brands_across_partitions"] == []
    assert report["campaigns_across_partitions"] == ["shared-campaign"]
    assert report["pass"] is False


def test_leakage_report_v2_exceptions_are_explicit_and_narrow() -> None:
    records = [
        _record("r1", canonical_entity="one.example", partition="development",
                brand_id="brand-a", campaign_id="shared-campaign"),
        _record("r2", canonical_entity="two.example", partition="validation",
                brand_id="brand-b", campaign_id="shared-campaign"),
    ]
    report = leakage_report_v2(
        records,
        exceptions={"campaigns": {"shared-campaign"}, "connected_groups": {"r1"}},
    )
    assert report["campaigns_across_partitions"] == []
    assert report["connected_groups_across_partitions"] == []
    assert report["pass"] is True
    assert report["exceptions_applied"] == {
        "campaigns": ["shared-campaign"], "connected_groups": ["r1"]
    }
    assert report["policy_version"] == "die03-leakage-policy-v1"
    with pytest.raises(ValueError, match="unknown leakage exception keys"):
        leakage_report_v2(records, exceptions={"everything": {"*"}})


def test_leakage_report_v2_reports_unknown_grouping() -> None:
    records = [
        _record("r1", canonical_entity="one.example", partition="development"),
        _record("r2", canonical_entity="two.example", partition="validation"),
    ]
    report = leakage_report_v2(records)
    assert report["unknown_grouping"]["count"] == 2
    assert report["unknown_grouping"]["record_ids"] == ["r1", "r2"]
    assert report["pass"] is True
    assert leakage_report_v2(records, report_unknown=False)["unknown_grouping"] is None


def test_leakage_report_v2_rejects_transitively_connected_groups() -> None:
    # No single brand/campaign/duplicate key spans partitions, but r1~r2 by
    # brand and r2~r3 by campaign make one connected group across partitions.
    records = [
        _record("r1", canonical_entity="one.example", partition="development",
                brand_id="brand-a", campaign_id="c1"),
        _record("r2", canonical_entity="two.example", partition="development",
                brand_id="brand-a", campaign_id="c2"),
        _record("r3", canonical_entity="three.example", partition="heldout",
                brand_id="brand-b", campaign_id="c2"),
    ]
    legacy = leakage_report(records)
    assert legacy["campaigns_across_partitions"] == ["c2"]
    assert legacy["pass"] is False
    # Exempting the campaign alone still leaves a group spanning partitions.
    report = leakage_report_v2(records, exceptions={"campaigns": {"c2"}})
    assert report["campaigns_across_partitions"] == []
    assert report["connected_groups_across_partitions"] == ["r1"]
    assert report["pass"] is False
