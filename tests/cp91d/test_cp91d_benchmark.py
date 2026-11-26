"""Deterministic CP9.1D before/after benchmark tests."""
from __future__ import annotations

from tests.cp91d import benchmark


def _stable(payload: dict) -> dict:
    result = dict(payload)
    result.pop("performance", None)
    return result


def test_scoring_benchmark_is_deterministic_and_shows_evidence_interpretation() -> None:
    first = benchmark.run()
    second = benchmark.run()
    assert _stable(first) == _stable(second)
    assert first["fixture_count"] == 18
    assert first["unsupported_positive_risk_claims"] == 0
    assert first["negative_only_high_risk_cases"] == 0
    assert first["duplicate_source_inflation_cases"] == 0
    assert first["contradictions_retained"] >= 1
    assert first["explanations_complete"] == 18
    assert first["new_tier_counts"].get("UNDETERMINED", 0) >= 3
    assert first["claims"]["statistical_calibration"] == "not performed"
