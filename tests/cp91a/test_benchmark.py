"""The offline benchmark must be deterministic apart from its timing field."""
from __future__ import annotations

from tests.cp91a import benchmark


def test_benchmark_runs_offline_and_reports_expected_counts() -> None:
    first = benchmark.run()
    second = benchmark.run()
    assert first["mode"] == "offline-fixtures-only"
    assert first["metrics"]["total_candidates"] == 21
    assert first["metrics"]["generated_only_candidates"] >= 1
    assert first["metrics"]["risk_scored_generated_only_candidates"] >= 1
    assert first["metrics"]["findings_emitted"] == 20  # raw heuristic baseline
    assert first["metrics"]["provider_failure_cases"] >= 3
    # CP9.1B activation: heuristics stay measurable but are no longer all
    # exposed as evidence-backed findings.
    assert first["metrics"]["evidence_backed_findings"] == 14
    assert first["metrics"]["discovery_candidates"] == 6
    assert first["metrics"]["generated_only_discovery_candidates"] == 2
    assert first["metrics"]["inconclusive_discovery_candidates"] == 4
    assert first["claims"]["real_world_precision"] == "not measured"

    def stable(payload: dict) -> dict:
        metrics = dict(payload["metrics"])
        metrics.pop("fixture_processing_time_ms")
        return {**payload, "metrics": metrics}

    assert stable(first) == stable(second)
