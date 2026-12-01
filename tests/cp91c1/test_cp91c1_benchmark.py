"""The offline CP9.1C-1 benchmark is deterministic apart from timings."""
from __future__ import annotations

from tests.cp91c1 import benchmark


def _stable(payload: dict) -> dict:
    result = dict(payload)
    result.pop("performance", None)
    return result


def test_benchmark_is_deterministic_and_shows_incremental_coverage() -> None:
    first = benchmark.run()
    second = benchmark.run()
    assert _stable(first) == _stable(second)
    assert first["mode"] == "offline-synthetic-only"
    assert first["verification_fixtures"]["total"] == 21
    assert first["verification_fixtures"]["eligible_for_findings"] == 15
    assert first["verification_fixtures"]["polarity_counts"]["NEGATIVE"] >= 1
    acme = first["brands"]["acmecorp.com"]
    assert acme["incremental_coverage"]["newly_covered"] > 0
    assert acme["incremental_coverage"]["synthetic_examples_covered_before"] == 0
    assert acme["upgraded"]["count"] > acme["baseline"]["count"]
    long_brand = next(v for k, v in first["brands"].items() if k.startswith("a" * 20))
    assert long_brand["invalid_rejected"] > 0
    assert first["claims"]["real_world_precision"] == "not measured"
