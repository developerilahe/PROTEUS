"""DIE-12 integration tests for the real application and persistence services.

Controlled transports only: no live provider request, scheduler execution,
unified-policy promotion, deployment or external monitoring activation. The
database-backed cases skip with an explicit reason unless an authorized
disposable PostgreSQL target is configured.
"""
from __future__ import annotations

import asyncio
import os
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

import app as app_module
from auth.deps import AuthContext, get_current_session, require_csrf, require_trusted_origin
from auth.tokens import hash_token
from core.monitoring.watchlist import WatchlistItem
from core.schemas import (
    CandidateSchema,
    DnsFactsSchema,
    EvidenceObservationSchema,
    FindingSchema,
    ScanPass,
    ScanResults,
    Status,
    Tier,
)
from persistence import service as monitoring_service
from persistence.deps import get_header_tenant_context

TENANT = "33333333-3333-3333-3333-333333333333"
USER = "44444444-4444-4444-4444-444444444444"
ORIGIN = "http://127.0.0.1:3000"
ENTITY = "login.example-monitor.test"


class FakeStore:
    """Core-surface monitoring store with no I/O and no collection callback."""

    def __init__(self):
        self.items: dict[tuple[str, str], object] = {}
        self.schedules: dict[tuple[str, str], dict] = {}
        self.jobs: dict[str, dict] = {}
        self.alerts: dict[str, dict] = {}
        self.states: dict[str, dict] = {}
        self.history: list[dict] = []
        self.quotas: dict[str, int] = {}
        self.collect_calls = 0

    # watchlist -----------------------------------------------------------
    def get_watchlist_item(self, tenant_id, item_id):
        return self.items.get((str(tenant_id), str(item_id)))

    def save_watchlist_item(self, item):
        self.items[(item.tenant_id, item.item_id)] = item
        return item

    def list_watchlist_items(self, tenant_id):
        return [item for (tenant, _), item in self.items.items() if tenant == str(tenant_id)]

    # schedule / jobs ------------------------------------------------------
    def get_schedule(self, tenant_id, item_id):
        return self.schedules.get((str(tenant_id), str(item_id)))

    def save_schedule(self, schedule):
        self.schedules[(schedule["tenant_id"], schedule["item_id"])] = schedule
        return schedule

    def get_job(self, tenant_id, job_id):
        return self.jobs.get(str(job_id))

    def list_jobs(self, tenant_id, limit=100, offset=0, item_id=None):
        rows = sorted(self.jobs.values(), key=lambda row: row.get("job_id", ""))
        return rows[offset:offset + limit]

    # alerts ---------------------------------------------------------------
    def get_alert_state(self, key):
        return self.states.get(key)

    def save_alert_state(self, key, state):
        self.states[key] = state

    def append_alert_occurrence(self, occurrence):
        record = occurrence.to_dict()
        self.alerts[record["fingerprint"]] = record

    def list_alert_states(self):
        return list(self.states)

    def list_alerts(self, tenant_id, limit=100, offset=0):
        return list(self.alerts.values())[offset:offset + limit]

    def acknowledge_alert(self, tenant_id, occurrence_id, actor=None, now=None):
        record = self.alerts.get(str(occurrence_id))
        if record is None:
            return None
        record["status"] = "ACKNOWLEDGED"
        record["ack_user_id"] = str(actor) if actor else None
        record["ack_at"] = now.isoformat() if now else datetime.now(timezone.utc).isoformat()
        self.alerts[str(occurrence_id)] = record
        return record

    # history / quotas -----------------------------------------------------
    def list_monitoring_history(self, tenant_id, limit=100, offset=0):
        return self.history[offset:offset + limit]

    def append_monitoring_history(self, tenant_id, event, payload=None):
        record = dict(event or payload or {})
        record.setdefault("tenant_id", str(tenant_id))
        record.setdefault("event_id", uuid.uuid4().hex)
        self.history.append(record)
        return record

    def quota_value(self, key):
        return self.quotas.get(key, 0)

    def quota_increment(self, key, amount, now=None):
        self.quotas[key] = self.quotas.get(key, 0) + amount
        return self.quotas[key]

    def collect(self, claim):
        self.collect_calls += 1
        return {}


class FakeManager:
    def __init__(self, store):
        self.store = store
        self.monitoring_store = store
        self.session_calls = 0

    @asynccontextmanager
    async def session(self):
        self.session_calls += 1

        class _Db:
            async def execute(self, *args, **kwargs):
                return None

            async def commit(self):
                return None

        yield _Db()


@pytest.fixture
def controlled(monkeypatch):
    store = FakeStore()
    manager = FakeManager(store)
    previous = getattr(app_module.app.state, "db", None)
    previous_activation = getattr(app_module.app.state, "monitoring_activation", None)
    app_module.app.state.db = manager
    app_module.app.state.monitoring_activation = None

    async def fake_auth():
        return AuthContext(
            user=SimpleNamespace(id=uuid.UUID(USER)),
            session=SimpleNamespace(csrf_token_hash=hash_token("csrf-value")),
            settings=SimpleNamespace(
                csrf_cookie="csrf", session_cookie="session",
                allowed_origins=[ORIGIN],
            ),
        )

    def tenant(role="owner"):
        async def dependency():
            return SimpleNamespace(
                role=role,
                organization=SimpleNamespace(id=uuid.UUID(TENANT)),
                user=SimpleNamespace(id=uuid.UUID(USER)),
                db=None,
            )
        return dependency

    overrides = {
        get_current_session: fake_auth,
        require_csrf: lambda: None,
        require_trusted_origin: lambda: None,
        get_header_tenant_context: tenant(),
    }
    app_module.app.dependency_overrides.update(overrides)
    client = TestClient(app_module.app, raise_server_exceptions=False)
    client.cookies.set("csrf", "csrf-value")
    client.headers.update({"Origin": ORIGIN, "X-CSRF-Token": "csrf-value"})
    try:
        yield client, store, manager, tenant
    finally:
        app_module.app.dependency_overrides.clear()
        client.close()
        app_module.app.state.db = previous
        app_module.app.state.monitoring_activation = previous_activation


def _authorized_item(store: FakeStore, *, lifecycle="ACTIVE", authorization="AUTHORIZED"):
    item = WatchlistItem(
        tenant_id=TENANT, item_id=uuid.uuid4().hex, entity=ENTITY,
        scope="DOMAIN", authorization_state=authorization, lifecycle=lifecycle,
        creator=USER, interval=3600,
    )
    store.save_watchlist_item(item)
    return item


def _finding():
    observation = EvidenceObservationSchema(
        observation_id="obs-monitor-1", domain=ENTITY, evidence_type="DNS_A",
        dimension="infrastructure", provider_id="fixture",
        upstream_source="fixture", polarity="NEUTRAL", status="OBSERVED",
        fingerprint="fp-monitor-1", value="203.0.113.10",
        collected_at="2026-11-30T00:00:00Z",
    )
    return FindingSchema(
        brand=ENTITY,
        candidate=CandidateSchema(
            domain=ENTITY, ascii_form=ENTITY, registrable="example-monitor.test",
            family="typosquatting", rule="exact", technique="domain",
            importance="High", weight=10,
        ),
        facts=DnsFactsSchema(a_records=["203.0.113.10"]),
        signals=[], tier=Tier.LOW, score=5, similarity_pct=95,
        mutation_type="Exact domain", status=Status.FIXTURE,
        evidence_observations=[observation],
    )


def _results():
    return ScanResults(
        scan_id=uuid.uuid4(), brand=ENTITY, scan_pass=ScanPass.BASELINE,
        online_enrich=False, inspect_websites=False, generated=1, tiers={},
        impact={}, findings=[_finding()], geo=[], clusters=[],
        completed_at=datetime.now(timezone.utc),
    )


def test_watchlist_lifecycle_and_bounded_pagination(controlled):
    client, store, manager, tenant = controlled
    created = client.post("/api/monitoring/watchlists", json={
        "entity": ENTITY, "scope": "DOMAIN", "interval_seconds": 3600,
        "authorization_state": "AUTHORIZED",
    })
    assert created.status_code == 200, created.text
    item = created.json()["item"]
    assert item["lifecycle"] == "ACTIVE"
    assert item["automatic_execution_enabled"] is False
    assert item["entity"] == ENTITY

    listing = client.get("/api/monitoring/watchlists?limit=1&offset=0").json()
    assert len(listing["items"]) == 1
    assert listing["next_offset"] is None

    item_id = item["item_id"]
    assert client.patch(
        f"/api/monitoring/watchlists/{item_id}",
        json={"interval_seconds": 7200, "authorization_state": "UNAUTHORIZED"},
    ).json()["item"]["authorization_state"] == "UNAUTHORIZED"
    assert client.post(f"/api/monitoring/watchlists/{item_id}/pause").json()["item"]["lifecycle"] == "PAUSED"
    assert client.post(f"/api/monitoring/watchlists/{item_id}/resume").json()["item"]["lifecycle"] == "ACTIVE"
    assert client.post(f"/api/monitoring/watchlists/{item_id}/archive").json()["item"]["lifecycle"] == "ARCHIVED"
    assert client.get(f"/api/monitoring/watchlists/{item_id}").json()["item"]["lifecycle"] == "ARCHIVED"


def test_mutations_require_writer_role_and_bounded_input(controlled):
    client, store, manager, tenant = controlled
    app_module.app.dependency_overrides[get_header_tenant_context] = tenant("viewer")
    denied = client.post("/api/monitoring/watchlists", json={"entity": ENTITY})
    assert denied.status_code == 403
    app_module.app.dependency_overrides[get_header_tenant_context] = tenant("owner")
    invalid = client.post("/api/monitoring/watchlists", json={
        "entity": ENTITY, "interval_seconds": 1, "automatic_execution_enabled": True,
    })
    assert invalid.status_code == 422
    assert "extra_forbidden" in invalid.text
    assert "true" not in invalid.text.lower()


def test_manual_investigation_needs_explicit_server_activation(controlled):
    client, store, manager, tenant = controlled
    item = _authorized_item(store)
    denied = client.post(
        f"/api/monitoring/watchlists/{item.item_id}/investigate", json={"note": "analyst"}
    ).json()
    assert denied["allowed"] is False
    assert "EXPLICIT_ACTIVATION_REQUIRED" in denied["reasons"]
    assert store.collect_calls == 0

    app_module.app.state.monitoring_activation = {
        "token": "controlled-token", "scopes": ["MONITORING:EXECUTE"],
    }
    allowed = client.post(
        f"/api/monitoring/watchlists/{item.item_id}/investigate", json={}
    ).json()
    assert allowed["allowed"] is True
    assert allowed["reasons"] == []


def test_no_unrestricted_scheduler_execution_endpoint(controlled):
    client, *_ = controlled
    paths = set(app_module.app.openapi()["paths"])
    assert not any("execute" in path or "run_due" in path for path in paths)
    assert client.post("/api/monitoring/jobs/run", json={}).status_code in (404, 405)


def test_alert_evaluation_reuses_observations_without_collection(controlled):
    client, store, manager, tenant = controlled
    previous = [{
        "observation_id": "obs-previous", "kind": "DNS", "entity_key": ENTITY,
        "status": "OBSERVED", "A": ["203.0.113.9"],
        "collected_at": "2026-11-29T00:00:00Z",
    }]
    current = [{
        "observation_id": "obs-current", "kind": "DNS", "entity_key": ENTITY,
        "status": "OBSERVED", "A": ["203.0.113.10"],
        "collected_at": "2026-11-30T00:00:00Z",
    }]
    result = asyncio.run(
        monitoring_service.evaluate_monitoring_alerts(
            manager, tenant_id=TENANT, item_id="item-1", entity=ENTITY,
            previous_observations=previous, current_observations=current,
            context={"tenant_id": TENANT, "entity": ENTITY, "entity_scope": "DOMAIN"},
        )
    )
    assert result["available"] is True
    assert result["evaluated_observations"] == 1
    assert result["alerts"]
    assert store.collect_calls == 0
    for alert in result["alerts"]:
        assert "score" not in alert and "cluster_size" not in alert
        assert alert["evidence_refs"]


def test_execution_denied_without_activation_never_collects(controlled, monkeypatch):
    client, store, manager, tenant = controlled
    item = _authorized_item(store)
    called = []

    async def forbidden(*args, **kwargs):
        called.append("create_scan")

    monkeypatch.setattr(app_module.persistence_service, "create_scan", forbidden)
    summary = asyncio.run(app_module.run_monitoring_target(
        manager=manager, tenant_id=uuid.UUID(TENANT), item_id=item.item_id,
        activation={}, context={"user_id": USER},
    ))
    assert summary["executed"] is False
    assert "ACTIVATION" in summary["reason"]
    assert called == []
    assert store.collect_calls == 0


def test_execution_rechecks_revocation_before_alerts(controlled, monkeypatch):
    client, store, manager, tenant = controlled
    item = _authorized_item(store)
    results = _results()

    async def fake_create_scan(db, *, organization_id, created_by_user_id, request):
        assert request.online_enrich is False and request.inspect_websites is False
        return SimpleNamespace(id=results.scan_id)

    async def fake_run(scan_id, organization_id, worker_id):
        # Target is paused while the investigation is running.
        store.save_watchlist_item(
            WatchlistItem.from_mapping({**item.to_dict(), "lifecycle": "PAUSED"})
        )
        return results

    monkeypatch.setattr(app_module.persistence_service, "create_scan", fake_create_scan)
    monkeypatch.setattr(app_module, "_run_scan_job", fake_run)
    summary = asyncio.run(app_module.run_monitoring_target(
        manager=manager, tenant_id=uuid.UUID(TENANT), item_id=item.item_id,
        activation={"token": "controlled-token", "scopes": ["MONITORING:EXECUTE"]},
        context={"user_id": USER},
    ))
    assert summary["executed"] is False
    assert "NOT_ACTIVE" in summary["reason"]
    assert summary["alerts"] == []
    assert store.collect_calls == 0


def test_health_and_history_are_explicit(controlled):
    client, store, manager, tenant = controlled
    health = client.get("/api/monitoring/health")
    assert health.status_code == 200
    assert health.json()["automatic_execution_enabled"] is False
    assert set(health.json()["components"]) >= {"store", "watchlist", "policy", "alerts"}
    history = client.get("/api/monitoring/history").json()
    assert history["available"] is True
    assert history["items"] == []


DB_SKIP_REASON = (
    "requires authorized disposable PostgreSQL test database "
    "(PROTEUS_TEST_DB_AUTHORIZATION=disposable-postgresql-authorized and all "
    "PROTEUS_TEST_*_DATABASE_URL values set)"
)


@pytest.mark.skipif(
    os.environ.get("PROTEUS_TEST_DB_AUTHORIZATION", "").strip()
    != "disposable-postgresql-authorized"
    or not all(
        os.environ.get(name, "").strip()
        for name in (
            "PROTEUS_TEST_DATABASE_URL", "PROTEUS_TEST_MIGRATION_DATABASE_URL",
            "PROTEUS_TEST_MAINT_DATABASE_URL", "PROTEUS_TEST_OPERATOR_DATABASE_URL",
            "PROTEUS_TEST_SUPERUSER_DATABASE_URL",
        )
    ),
    reason=DB_SKIP_REASON,
)
def test_real_store_wiring_with_disposable_database():
    """Placeholder for the mode-B durable-store wiring check."""
    from db_safety import verify_test_database

    assert verify_test_database() == "B"
