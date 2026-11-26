"""The offline intelligence benchmark is deterministic aside from timing."""
from __future__ import annotations

from tests.cp91c2 import benchmark


def test_benchmark_is_deterministic_and_reports_expected_semantics() -> None:
    first = benchmark.run()
    second = benchmark.run()
    assert first["mode"] == "offline-synthetic-only"
    assert first["scenario_count"] >= 15
    assert first["metrics"]["provider_requests"] == 8
    assert first["metrics"]["candidate_duplicates_collapsed"] == 3
    assert first["metrics"]["retries"] == 0
    assert first["metrics"]["duplicated_observations"] >= 2
    assert first["metrics"]["contradictions"] >= 1
    assert first["metrics"]["provider_failures"] >= 2
    assert first["claims"]["real_world_precision"].startswith("not measured")

    def stable(payload: dict) -> dict:
        result = dict(payload)
        result.pop("performance", None)
        return result

    assert stable(first) == stable(second)
