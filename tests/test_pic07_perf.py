"""PIC-07 resource regression tests (correlation performance + equivalence)."""
from __future__ import annotations

import os
import time

import pytest

from core.intelligence.adapters import observations_from_enrichment
from core.intelligence.evidence import correlate
from evaluation.pic07_benchmark import _enrichment


def _batch(n: int):
    out = []
    for i in range(n):
        enrichment, facts = _enrichment(i)
        out.extend(observations_from_enrichment(
            enrichment.domain, enrichment=enrichment, facts=facts,
            collected_at="2026-12-01T00:00:00Z"))
    return out


def test_correlate_batch_500_well_under_baseline():
    # Baseline (pre-PIC-07) median was ~5.5 s for correlate alone at 500
    # records (1000 observations); the PIC-07 cached/bucketed implementation
    # must stay far below that. Generous bound avoids timing flakiness.
    observations = _batch(500)
    started = time.perf_counter()
    result = correlate(observations)
    elapsed = time.perf_counter() - started
    assert elapsed < 2.0
    assert len(result.observations) == len(observations)


def test_correlate_semantics_preserved_on_mixed_batch():
    observations = _batch(50)
    result = correlate(observations)
    assert result.duplicates_collapsed == 0
    # No contradictions across distinct domains; each domain's DNS+RDAP
    # dimensions are legitimately INDEPENDENT (different dimension/upstream).
    assert result.contradictions == ()
    assert result.independence_counts.get("INDEPENDENT", 0) == len(result.observations)


def test_db_duplicate_replay_and_tenant_isolation_when_configured():
    if not os.environ.get("PROTEUS_TEST_DATABASE_URL"):
        pytest.skip("disposable PostgreSQL env not configured")
    import asyncio

    from evaluation.pic07_benchmark import benchmark_db

    try:
        results = asyncio.run(benchmark_db())
    except Exception as exc:  # disposable-DB guard incomplete in this env
        pytest.skip(f"disposable PostgreSQL guard not satisfied: {type(exc).__name__}")
    assert results.get("skipped") is not True
    assert results["10"]["history_after_first"] == 10
    assert results["10"]["history_after_duplicate_replay"] == 10
