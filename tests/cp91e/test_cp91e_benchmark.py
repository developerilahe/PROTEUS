"""Consolidated benchmark determinism and consistency assertions."""
from __future__ import annotations

from tests.cp91e import benchmark, consistency


def test_consistency_checks_pass() -> None:
    result = consistency.check()
    assert result["findings_checked"] >= 2
    assert result["modern_primary_tier_matches"] == 1
    assert result["legacy_labelled_correctly"] == 1
    assert result["negative_only_incorrect_existence_claims"] == 0
    assert result["generated_only_exposed_as_findings"] == 0
    assert result["cluster_basis_mismatches"] == 0
    assert result["impact_signal_mismatches"] == 0
    assert result["explicit_assessment_fields_present"] == 1


def test_consolidated_benchmark_is_deterministic() -> None:
    first = benchmark.run()
    second = benchmark.run()
    assert first["mode"] == "offline-synthetic-only"
    assert first["api_export_parity"] is True
    assert first["claims"]["statistical_calibration"] == "not performed"
    assert first["consistency"]["cluster_basis_mismatches"] == 0
    assert first["schema_fields"]["finding_field_count"] > 30

    def stable(value):
        if isinstance(value, dict):
            return {
                key: stable(item)
                for key, item in value.items()
                if key != "performance" and not key.endswith("_ms")
            }
        if isinstance(value, list):
            return [stable(item) for item in value]
        return value

    assert stable(first) == stable(second)
