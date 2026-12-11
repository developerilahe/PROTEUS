"""PIC-05 historical replay regression tests (pure scenarios always run)."""
from __future__ import annotations

import os

import pytest

from core.temporal.engine import ChangeEngine
from evaluation.pic05_replay import pure_scenarios, relationship_integrity


def test_all_twelve_pure_replay_scenarios_pass():
    scenarios = pure_scenarios()
    assert len(scenarios) == 12
    failed = [s for s in scenarios if not s["passed"]]
    assert failed == [], failed


def test_out_of_order_observation_is_not_treated_as_current():
    engine = ChangeEngine()
    previous = {"domain": "a.example", "observation_id": "o1",
                "observed_at": "2026-02-01T00:00:00Z",
                "values": {"A": ["203.0.113.10"]}}
    older = {"domain": "a.example", "observation_id": "o0",
             "observed_at": "2026-01-01T00:00:00Z",
             "values": {"A": ["203.0.113.99"]}}
    results = engine.compare(previous, older, kind="dns")
    assert results and all(r.outcome.value == "INCOMPARABLE" for r in results)
    assert all("out-of-order" in r.reason for r in results)


def test_equal_timestamps_are_not_out_of_order():
    engine = ChangeEngine()
    previous = {"domain": "a.example", "observation_id": "o1",
                "observed_at": "2026-02-01T00:00:00Z",
                "values": {"A": ["203.0.113.10"]}}
    same_time = {"domain": "a.example", "observation_id": "o2",
                 "observed_at": "2026-02-01T00:00:00Z",
                 "values": {"A": ["203.0.113.99"]}}
    results = engine.compare(previous, same_time, kind="dns")
    assert any(r.outcome.value == "CHANGED" for r in results)


def test_relationship_integrity_shared_ip_association_only():
    result = relationship_integrity()
    assert result["shared_infrastructure_is_association_only"] is True
    assert result["ownership_edge_types"] == []
    assert result["forbidden_claims_in_explanations"] == []


def test_db_replay_when_disposable_postgres_configured():
    if not os.environ.get("PROTEUS_TEST_DATABASE_URL"):
        pytest.skip("disposable PostgreSQL env not configured (Mode A pure tests above still run)")
    from evaluation.pic05_replay import db_replay
    import asyncio

    result = asyncio.run(db_replay())
    assert result["skipped"] is False
    assert result["history_items_dns"] == 2
    assert result["history_after_restart_dns"] == 2
    assert result["tenant_isolation_other_tenant_items"] == 0
    assert "CHANGED" in result["changed_comparison_outcomes"]
