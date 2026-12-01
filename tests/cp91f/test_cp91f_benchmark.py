"""Determinism and consistency assertions for the CP9.1F closure benchmark."""
from __future__ import annotations

from tests.cp91f import benchmark


def test_closure_benchmark_is_deterministic_and_clean() -> None:
    first = benchmark.run()
    second = benchmark.run()
    assert first["mode"] == "offline-synthetic-only"
    assert first["after"]["map_threat_tier_mismatches"] == 0
    assert first["after"]["incorrect_stale_current_classifications"] == 0
    assert first["after"]["api_export_parity"] is True
    assert first["after"]["generated_only_findings_exposed"] == 0
    assert first["claims"]["statistical_calibration"] == "not performed"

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
