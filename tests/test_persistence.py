"""CP4 persistence, execution, recovery, URL inspection, and API tests."""
from __future__ import annotations

import asyncio
import uuid
from datetime import datetime, timedelta, timezone

import pytest
from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine

import app as app_module
from auth.service import create_user
from core.schemas import (
    CandidateSchema,
    ClusterSchema,
    DiscoveryCandidateSchema,
    FindingSchema,
    InspectionResultSchema,
    ScanResults,
    Status,
    Tier,
    VerificationSchema,
    UrlInfrastructureSchema,
    UrlRegistrationSchema,
    UrlRiskEvaluation,
)
from db.models import Scan, ScanSummary, UrlInspection
from persistence import service as persistence_service
from tenancy.db_context import set_organization_context, set_user_context

ROOT = __import__("pathlib").Path(__file__).resolve().parents[1]
APP_URL = __import__("os").environ.get("PROTEUS_TEST_DATABASE_URL", "").strip()
MIGRATION_URL = __import__("os").environ.get(
    "PROTEUS_TEST_MIGRATION_DATABASE_URL", ""
).strip()

pytestmark = pytest.mark.skipif(
    not (APP_URL and MIGRATION_URL),
    reason="set PROTEUS_TEST_DATABASE_URL and PROTEUS_TEST_MIGRATION_DATABASE_URL",
)

ORIGIN = {"Origin": "http://testserver"}
PASSWORD = "correct horse battery staple"


def _alembic_config() -> Config:
    config = Config(str(ROOT / "alembic.ini"))
    config.set_main_option("script_location", str(ROOT / "migrations"))
    config.set_main_option("prepend_sys_path", str(ROOT))
    return config


async def _owner_execute(sql: str, params: dict | None = None):
    engine = create_async_engine(MIGRATION_URL)
    try:
        async with engine.begin() as connection:
            await connection.execute(text(sql), params or {})
    finally:
        await engine.dispose()


async def _truncate_all() -> None:
    await _owner_execute(
        "TRUNCATE url_inspections, scan_summaries, scan_clusters, "
        "scan_findings, scans, organization_invitations, "
        "organization_memberships, organizations, password_reset_tokens, "
        "invitations, user_sessions, users CASCADE"
    )


async def _create_user(email: str):
    manager = app_module.app.state.db
    async with manager.session() as db:
        user = await create_user(db, email=email, password=PASSWORD)
        await db.commit()
        return user.id


@pytest.fixture()
def client(monkeypatch):
    monkeypatch.setenv("PROTEUS_ENV", "test")
    monkeypatch.setenv("PROTEUS_COOKIE_SECURE", "false")
    monkeypatch.setenv("PROTEUS_ALLOWED_ORIGINS", "http://testserver")
    monkeypatch.setenv("PROTEUS_PUBLIC_BASE_URL", "http://testserver")
    monkeypatch.setenv("PROTEUS_DATABASE_URL", APP_URL)
    monkeypatch.setenv("PROTEUS_MIGRATION_DATABASE_URL", MIGRATION_URL)
    command.upgrade(_alembic_config(), "head")
    with TestClient(app_module.app) as test_client:
        test_client.portal.call(_truncate_all)
        yield test_client


def _login(client: TestClient, email: str) -> tuple[str, str]:
    response = client.post(
        "/api/auth/login",
        json={"email": email, "password": PASSWORD},
        headers=ORIGIN,
    )
    assert response.status_code == 200, response.text
    body = response.json()
    return body["csrf_token"], body["user"]["id"]


def _personal_org(client: TestClient) -> dict:
    response = client.get("/api/organizations")
    assert response.status_code == 200, response.text
    return next(o for o in response.json() if o["kind"] == "personal")


def _headers(csrf: str, org_id: str | None = None) -> dict[str, str]:
    headers = {**ORIGIN, "X-CSRF-Token": csrf}
    if org_id:
        headers["X-Organization-Id"] = org_id
    return headers


def _start_scan(client: TestClient, csrf: str, org_id: str, brand: str = "microsoft"):
    return client.post(
        "/api/scan",
        json={"brand": brand},
        headers=_headers(csrf, org_id),
    )


def _wait_complete(client: TestClient, scan_id: str, timeout: float = 30.0):
    import time as _time

    deadline = _time.monotonic() + timeout
    while _time.monotonic() < deadline:
        status = client.get(f"/api/scan/{scan_id}/status")
        assert status.status_code == 200, status.text
        body = status.json()
        if body["status"] in ("complete", "failed"):
            return body
        _time.sleep(0.2)
    raise AssertionError("scan did not finish")


def _minimal_finding(domain: str = "example.com") -> FindingSchema:
    candidate = CandidateSchema(
        domain=domain,
        ascii_form=domain,
        registrable=domain,
        family="test",
        rule="test",
        technique="test",
        importance="Low",
        weight=10,
    )
    return FindingSchema(
        brand="example.com",
        candidate=candidate,
        tier=Tier.LOW,
        score=10,
        similarity_pct=20,
        mutation_type="Test",
        status=Status.FIXTURE,
    )


def _minimal_cluster(ip: str = "203.0.113.10") -> ClusterSchema:
    return ClusterSchema(
        ip=ip,
        asn="AS64500",
        org="Test Org",
        country="US",
        role="hosting",
        members=[],
        threats=1,
        confidence=50,
        caveat="test",
    )


def _minimal_results(scan_id: uuid.UUID, *, clusters=None) -> ScanResults:
    return ScanResults(
        scan_id=scan_id,
        brand="example.com",
        scan_pass=1,
        online_enrich=False,
        inspect_websites=False,
        generated=1,
        tiers={"LOW": 1},
        impact={},
        findings=[_minimal_finding()],
        geo=[],
        clusters=clusters if clusters is not None else [_minimal_cluster()],
        completed_at=datetime.now(timezone.utc),
    )


async def _create_queued_scan(
    user_id: uuid.UUID, org_id: uuid.UUID, brand: str = "example.com"
) -> uuid.UUID:
    from core.schemas import ScanRequest

    manager = app_module.app.state.db
    async with manager.session() as db:
        await set_user_context(db, user_id)
        await set_organization_context(db, org_id)
        scan = await persistence_service.create_scan(
            db,
            organization_id=org_id,
            created_by_user_id=user_id,
            request=ScanRequest(brand=brand),
        )
        await db.commit()
        return scan.id


async def _claim(scan_id: uuid.UUID, org_id: uuid.UUID, worker: str):
    manager = app_module.app.state.db
    async with manager.session() as db:
        await set_organization_context(db, org_id)
        claimed = await persistence_service.claim_scan(
            db,
            scan_id=scan_id,
            organization_id=org_id,
            worker_id=worker,
            lease_seconds=120,
        )
        await db.commit()
        return claimed


async def _fetch_scan(scan_id: uuid.UUID, org_id: uuid.UUID) -> Scan:
    manager = app_module.app.state.db
    async with manager.session() as db:
        await set_organization_context(db, org_id)
        return await db.get(Scan, scan_id)


async def _count(org_id: uuid.UUID | None, sql: str, params: dict | None = None):
    manager = app_module.app.state.db
    async with manager.session() as db:
        if org_id is not None:
            await set_organization_context(db, org_id)
        return (await db.execute(text(sql), params or {})).scalar()


def test_scan_persists_and_survives_manager_restart(client: TestClient) -> None:
    client.portal.call(_create_user, "owner@example.com")
    csrf, _user_id = _login(client, "owner@example.com")
    org = _personal_org(client)

    started = _start_scan(client, csrf, org["id"])
    assert started.status_code == 200, started.text
    scan_id = started.json()["scan_id"]

    final = _wait_complete(client, scan_id)
    assert final["status"] == "complete", final

    results = client.get(f"/api/scan/{scan_id}/results")
    assert results.status_code == 200, results.text
    body = results.json()
    assert body["brand"] == "microsoft"
    assert body["findings"]
    assert body["scan_id"] == scan_id

    stored = client.portal.call(
        _count,
        uuid.UUID(org["id"]),
        "SELECT payload_version FROM scan_findings WHERE scan_id = :scan "
        "ORDER BY position LIMIT 1",
        {"scan": uuid.UUID(scan_id)},
    )
    assert stored == 1

    payload = client.portal.call(
        _count,
        uuid.UUID(org["id"]),
        "SELECT payload FROM scan_findings WHERE scan_id = :scan "
        "ORDER BY position LIMIT 1",
        {"scan": uuid.UUID(scan_id)},
    )
    assert payload == body["findings"][0]

    manager = app_module.app.state.db

    async def restart():
        await manager.shutdown()
        await manager.startup()

    client.portal.call(restart)
    again = client.get(f"/api/scan/{scan_id}/results")
    assert again.status_code == 200, again.text
    assert again.json() == body

    history = client.get("/api/scans", headers={"X-Organization-Id": org["id"]})
    assert history.status_code == 200
    assert any(item["scan_id"] == scan_id for item in history.json()["items"])


def test_atomic_completion_rolls_back_on_result_conflict(
    client: TestClient,
) -> None:
    user_id = client.portal.call(_create_user, "owner@example.com")
    csrf, _ = _login(client, "owner@example.com")
    org = _personal_org(client)
    org_id = uuid.UUID(org["id"])

    scan_id = client.portal.call(_create_queued_scan, user_id, org_id)
    claimed = client.portal.call(_claim, scan_id, org_id, "worker-a")
    assert claimed is not None

    duplicate_clusters = [_minimal_cluster(), _minimal_cluster()]
    results = _minimal_results(scan_id, clusters=duplicate_clusters)
    with pytest.raises(Exception):
        client.portal.call(_persist, scan_id, org_id, results)

    scan = client.portal.call(_fetch_scan, scan_id, org_id)
    assert scan.status == "running"
    findings = client.portal.call(
        _count,
        org_id,
        "SELECT count(*) FROM scan_findings WHERE scan_id = :scan",
        {"scan": scan_id},
    )
    assert findings == 0
    summary = client.portal.call(
        _count,
        org_id,
        "SELECT count(*) FROM scan_summaries WHERE scan_id = :scan",
        {"scan": scan_id},
    )
    assert summary == 0

    client.portal.call(
        _mark_failed, scan_id, org_id, "worker-a", "engine_error",
        "Scan failed unexpectedly. Please retry.",
    )
    scan = client.portal.call(_fetch_scan, scan_id, org_id)
    assert scan.status == "failed"
    assert scan.failure_code == "engine_error"


async def _persist(scan_id, org_id, results, worker="worker-a"):
    await persistence_service.persist_results(
        app_module.app.state.db,
        scan_id=scan_id,
        organization_id=org_id,
        worker_id=worker,
        results=results,
    )


async def _mark_failed(scan_id, org_id, worker, code, message):
    await persistence_service.mark_failed(
        app_module.app.state.db,
        scan_id=scan_id,
        organization_id=org_id,
        worker_id=worker,
        failure_code=code,
        failure_message=message,
    )


async def _cleanup(settings):
    return await persistence_service.cleanup_url_inspections(
        app_module.app.state.db, settings, force=True
    )


async def _recover(manager, worker):
    return await persistence_service.recover_on_startup(
        manager, worker_id=worker
    )


def test_claim_is_atomic_and_terminal_states_are_immutable(
    client: TestClient,
) -> None:
    user_id = client.portal.call(_create_user, "owner@example.com")
    _csrf, _ = _login(client, "owner@example.com")
    org = _personal_org(client)
    org_id = uuid.UUID(org["id"])
    scan_id = client.portal.call(_create_queued_scan, user_id, org_id)

    first = client.portal.call(_claim, scan_id, org_id, "worker-a")
    second = client.portal.call(_claim, scan_id, org_id, "worker-b")
    assert first is not None
    assert second is None

    client.portal.call(
        _mark_failed, scan_id, org_id, "worker-a", "engine_error",
        "Scan failed unexpectedly. Please retry.",
    )

    import time as _time

    async def late_progress():
        manager = app_module.app.state.db
        async with manager.session() as db:
            await set_organization_context(db, org_id)
            applied = await persistence_service.update_progress_in_session(
                db,
                scan_id=scan_id,
                organization_id=org_id,
                worker_id="worker-a",
                lease_seconds=120,
                progress_pct=50,
            )
            await db.commit()
            return applied

    assert client.portal.call(late_progress) is False
    scan = client.portal.call(_fetch_scan, scan_id, org_id)
    assert scan.status == "failed"
    assert scan.progress_pct == 0


def test_recovery_marks_interrupted_and_lists_queued(
    client: TestClient,
) -> None:
    user_id = client.portal.call(_create_user, "owner@example.com")
    _csrf, _ = _login(client, "owner@example.com")
    org = _personal_org(client)
    org_id = uuid.UUID(org["id"])
    interrupted = client.portal.call(_create_queued_scan, user_id, org_id, "a.com")
    completed = client.portal.call(_create_queued_scan, user_id, org_id, "b.com")
    queued = client.portal.call(_create_queued_scan, user_id, org_id, "c.com")

    client.portal.call(_claim, interrupted, org_id, "old-worker")
    claimed = client.portal.call(_claim, completed, org_id, "old-worker")
    assert claimed is not None
    client.portal.call(
        _persist, completed, org_id, _minimal_results(completed), "old-worker"
    )

    manager = app_module.app.state.db
    scheduled = client.portal.call(_recover, manager, "new-worker")
    assert (queued, org_id) in scheduled
    assert all(scan_id != completed for scan_id, _ in scheduled)

    bad = client.portal.call(_fetch_scan, interrupted, org_id)
    assert bad.status == "failed"
    assert bad.failure_code == "interrupted"
    assert "restart" in (bad.failure_message or "").lower()

    good = client.portal.call(_fetch_scan, completed, org_id)
    assert good.status == "completed"

    still_queued = client.portal.call(_fetch_scan, queued, org_id)
    assert still_queued.status == "queued"


def test_history_pagination_and_tenant_isolation(client: TestClient) -> None:
    client.portal.call(_create_user, "a@example.com")
    client.portal.call(_create_user, "b@example.com")
    a_csrf, _ = _login(client, "a@example.com")
    a_org = _personal_org(client)
    created = []
    for brand in ("a.com", "b.com", "c.com"):
        response = _start_scan(client, a_csrf, a_org["id"], brand)
        assert response.status_code == 200
        created.append(response.json()["scan_id"])

    history = client.get(
        "/api/scans?limit=2", headers={"X-Organization-Id": a_org["id"]}
    )
    assert history.status_code == 200
    body = history.json()
    assert len(body["items"]) == 2
    assert body["next_offset"] == 2

    b_csrf, _ = _login(client, "b@example.com")
    b_org = _personal_org(client)
    guess = client.get(f"/api/scan/{created[0]}/status")
    assert guess.status_code == 404
    assert client.get(f"/api/scan/{created[0]}/results").status_code == 404
    assert (
        client.get(f"/api/export/csv?scan_id={created[0]}").status_code == 404
    )
    assert (
        client.get(
            f"/api/export/misp/example.com?scan_id={created[0]}"
        ).status_code
        == 404
    )
    assert (
        client.get(f"/api/takedown/example.com?scan_id={created[0]}").status_code
        == 404
    )
    b_history = client.get(
        "/api/scans", headers={"X-Organization-Id": b_org["id"]}
    ).json()
    assert all(item["scan_id"] not in created for item in b_history["items"])

    # The viewer role is read-only.
    viewer_id = client.portal.call(_create_user, "viewer@example.com")
    client.portal.call(
        _owner_execute,
        "INSERT INTO organization_memberships "
        "(organization_id, user_id, role, status) VALUES (:org, :user, 'viewer', 'active') "
        "ON CONFLICT (organization_id, user_id) DO UPDATE SET role='viewer', status='active'",
        {"org": uuid.UUID(a_org["id"]), "user": viewer_id},
    )
    viewer_csrf, _ = _login(client, "viewer@example.com")
    assert (
        _start_scan(client, viewer_csrf, a_org["id"]).status_code == 403
    )
    assert (
        client.post(
            "/api/scan",
            json={"brand": "x.com"},
            headers=_headers(viewer_csrf),
        ).status_code
        == 400
    )


def test_revoked_membership_blocks_scan_access(client: TestClient) -> None:
    client.portal.call(_create_user, "owner@example.com")
    client.portal.call(_create_user, "member@example.com")
    owner_csrf, owner_id = _login(client, "owner@example.com")
    org = _personal_org(client)
    # Replace personal-only membership model: use a shared org for this test.
    created = client.post(
        "/api/organizations",
        json={"name": "Shared"},
        headers=_headers(owner_csrf, org["id"]),
    )
    assert created.status_code == 201, created.text
    shared = created.json()

    member_id = client.portal.call(_user_id_by_email, "member@example.com")
    client.portal.call(
        _owner_execute,
        "INSERT INTO organization_memberships "
        "(organization_id, user_id, role, status) VALUES (:org, :user, 'member', 'active') "
        "ON CONFLICT (organization_id, user_id) DO UPDATE SET role='member', status='active'",
        {"org": uuid.UUID(shared["id"]), "user": member_id},
    )

    owner_csrf, _ = _login(client, "owner@example.com")
    scan_response = _start_scan(client, owner_csrf, shared["id"])
    assert scan_response.status_code == 200
    scan_id = scan_response.json()["scan_id"]
    _wait_complete(client, scan_id)

    member_csrf, _ = _login(client, "member@example.com")
    assert client.get(f"/api/scan/{scan_id}/status").status_code == 200
    owner_csrf, _ = _login(client, "owner@example.com")
    removed = client.delete(
        f"/api/organizations/{shared['id']}/members/{member_id}",
        headers=_headers(owner_csrf),
    )
    assert removed.status_code == 204
    member_csrf, _ = _login(client, "member@example.com")
    assert client.get(f"/api/scan/{scan_id}/status").status_code == 404
    assert client.get(f"/api/scan/{scan_id}/results").status_code == 404


async def _user_id_by_email(email: str) -> uuid.UUID:
    from sqlalchemy import select

    from db.models import User

    manager = app_module.app.state.db
    async with manager.session() as db:
        return (
            await db.execute(select(User.id).where(User.email == email))
        ).scalar_one()


def _url_evaluation(url: str = "https://example.com/") -> UrlRiskEvaluation:
    now = datetime.now(timezone.utc)
    return UrlRiskEvaluation(
        url=url,
        final_url=url,
        hostname="example.com",
        registrable="example.com",
        reference_brand="example",
        risk_score=20,
        severity=Tier.LOW,
        confidence_score=50,
        confidence_level="medium",
        signals=[],
        registration=UrlRegistrationSchema(),
        infrastructure=UrlInfrastructureSchema(),
        inspection=InspectionResultSchema(
            domain="example.com",
            url=url,
            final_url=url,
            visible_text="example",
            timestamp=now,
            inspection_duration_ms=1,
        ),
        business_impact={},
        evaluated_at=now,
    )


def test_url_inspection_persistence_retention_and_isolation(
    client: TestClient, monkeypatch
) -> None:
    client.portal.call(_create_user, "a@example.com")
    client.portal.call(_create_user, "b@example.com")
    a_csrf, _ = _login(client, "a@example.com")
    a_org = _personal_org(client)

    async def fake_evaluate(url, brand=None, browser_service=None):
        return _url_evaluation(url)

    monkeypatch.setattr(app_module, "evaluate_url_risk", fake_evaluate)

    created = client.post(
        "/api/inspect-url",
        json={"url": "https://example.com/", "brand": "example"},
        headers=_headers(a_csrf, a_org["id"]),
    )
    assert created.status_code == 200, created.text
    inspection_id = created.json()["inspection_id"]
    assert inspection_id

    listing = client.get(
        "/api/url-inspections", headers={"X-Organization-Id": a_org["id"]}
    )
    assert listing.status_code == 200
    assert listing.json()["items"][0]["inspection_id"] == inspection_id

    detail = client.get(
        f"/api/url-inspections/{inspection_id}",
        headers={"X-Organization-Id": a_org["id"]},
    )
    assert detail.status_code == 200
    assert detail.json()["result"]["risk_score"] == 20

    b_csrf, _ = _login(client, "b@example.com")
    b_org = _personal_org(client)
    assert (
        client.get(
            f"/api/url-inspections/{inspection_id}",
            headers={"X-Organization-Id": b_org["id"]},
        ).status_code
        == 404
    )
    assert (
        client.post(
            "/api/inspect-url",
            json={"url": "https://example.com/"},
            headers=_headers(b_csrf),
        ).status_code
        == 400
    )

    async def age_row():
        manager = app_module.app.state.db
        async with manager.session() as db:
            await set_organization_context(db, uuid.UUID(a_org["id"]))
            row = await db.get(UrlInspection, uuid.UUID(inspection_id))
            row.created_at = datetime.now(timezone.utc) - timedelta(days=400)
            await db.commit()

    client.portal.call(age_row)
    from persistence.config import PersistenceSettings

    settings = PersistenceSettings(
        lease_seconds=120,
        progress_min_interval_seconds=2.0,
        url_retention_days=180,
        url_max_bytes=1048576,
        cleanup_batch=500,
        cleanup_interval_seconds=3600,
    )
    deleted = client.portal.call(_cleanup, settings)
    assert deleted >= 1
    assert (
        client.get(
            f"/api/url-inspections/{inspection_id}",
            headers={"X-Organization-Id": a_org["id"]},
        ).status_code
        == 404
    )


def test_url_failure_is_persisted_with_sanitized_error(
    client: TestClient, monkeypatch
) -> None:
    client.portal.call(_create_user, "a@example.com")
    a_csrf, _ = _login(client, "a@example.com")
    a_org = _personal_org(client)

    async def failing_evaluate(url, brand=None, browser_service=None):
        raise app_module.UrlRiskError("destination is not permitted")

    monkeypatch.setattr(app_module, "evaluate_url_risk", failing_evaluate)
    response = client.post(
        "/api/inspect-url",
        json={"url": "http://127.0.0.1/", "brand": None},
        headers=_headers(a_csrf, a_org["id"]),
    )
    assert response.status_code == 422

    listing = client.get(
        "/api/url-inspections", headers={"X-Organization-Id": a_org["id"]}
    )
    assert listing.status_code == 200
    item = listing.json()["items"][0]
    assert item["status"] == "failed"
    assert item["risk_score"] is None

    detail = client.get(
        f"/api/url-inspections/{item['inspection_id']}",
        headers={"X-Organization-Id": a_org["id"]},
    )
    assert detail.status_code == 200
    assert detail.json()["failure_code"] == "evaluation_error"
    assert detail.json()["result"] is None
    assert "destination is not permitted" not in detail.text


def test_payload_size_limit_is_enforced(client: TestClient) -> None:
    import asyncio as _asyncio

    async def scenario():
        with pytest.raises(persistence_service.PayloadTooLarge):
            await persistence_service.persist_url_success(
                db=None,  # size check happens before database use
                organization_id=uuid.uuid4(),
                created_by_user_id=uuid.uuid4(),
                evaluation=_url_evaluation(),
                max_bytes=10,
            )

    _asyncio.run(scenario())


def test_unsupported_payload_version_returns_sanitized_error(
    client: TestClient,
) -> None:
    client.portal.call(_create_user, "owner@example.com")
    csrf, _ = _login(client, "owner@example.com")
    org = _personal_org(client)
    started = _start_scan(client, csrf, org["id"], "microsoft")
    scan_id = started.json()["scan_id"]
    _wait_complete(client, scan_id)

    async def bump_version():
        from sqlalchemy import update

        from db.models import ScanFinding

        manager = app_module.app.state.db
        async with manager.session() as db:
            await set_organization_context(db, uuid.UUID(org["id"]))
            await db.execute(
                update(ScanFinding)
                .where(ScanFinding.scan_id == uuid.UUID(scan_id))
                .values(payload_version=2)
            )
            await db.commit()

    client.portal.call(bump_version)
    response = client.get(f"/api/scan/{scan_id}/results")
    assert response.status_code == 500
    assert response.json()["detail"] == "Stored scan results cannot be read"
    assert "payload" not in response.text.lower()


async def _load_results(scan_id: uuid.UUID, org_id: uuid.UUID):
    manager = app_module.app.state.db
    async with manager.session() as db:
        await set_organization_context(db, org_id)
        scan = await db.get(Scan, scan_id)
        return await persistence_service.load_results(db, scan)


def test_cp91b_discovery_candidates_round_trip_and_partition(
    client: TestClient,
) -> None:
    """No migration: candidates are discriminator rows in scan_findings."""
    user_id = client.portal.call(_create_user, "cp91b-owner@example.com")
    _login(client, "cp91b-owner@example.com")
    org = _personal_org(client)
    org_id = uuid.UUID(org["id"])
    scan_id = client.portal.call(_create_queued_scan, user_id, org_id)
    assert client.portal.call(_claim, scan_id, org_id, "worker-a") is not None

    results = _minimal_results(scan_id, clusters=[])
    results.discovery_candidates = [
        DiscoveryCandidateSchema(
            domain="acmecorp-4uth.example",
            ascii_form="acmecorp-4uth.example",
            registrable="acmecorp-4uth.example",
            technique="suffix_addition",
            rule="append_token",
            importance="High",
            weight=70,
            provenance={"source": "permutation"},
            verification=VerificationSchema(
                observation="GENERATED_ONLY",
                disposition="DISCOVERY_CANDIDATE",
                eligible=False,
                label="Generated candidate — not independently observed",
            ),
        )
    ]
    results.discovery_candidates_total = 2
    client.portal.call(_persist, scan_id, org_id, results)

    loaded = client.portal.call(_load_results, scan_id, org_id)
    assert len(loaded.findings) == 1
    assert len(loaded.discovery_candidates) == 1
    assert loaded.discovery_candidates_total == 2
    assert loaded.discovery_candidates_total_is_exact is True
    assert loaded.findings[0].verification.observation == "LEGACY_UNKNOWN"
    candidate = loaded.discovery_candidates[0]
    assert candidate.verification.observation == "GENERATED_ONLY"
    assert "score" not in DiscoveryCandidateSchema.model_fields
    scan = client.portal.call(_fetch_scan, scan_id, org_id)
    assert scan.findings_so_far == 1  # candidates do not inflate finding counts


def test_cp91f_capped_candidate_total_survives_reload(client: TestClient) -> None:
    """The true total must not collapse to the retained sample after reload."""
    user_id = client.portal.call(_create_user, "cp91f-owner@example.com")
    _login(client, "cp91f-owner@example.com")
    org = _personal_org(client)
    org_id = uuid.UUID(org["id"])
    scan_id = client.portal.call(_create_queued_scan, user_id, org_id)
    assert client.portal.call(_claim, scan_id, org_id, "worker-a") is not None

    results = _minimal_results(scan_id, clusters=[])
    results.discovery_candidates = [
        DiscoveryCandidateSchema(
            domain=f"candidate-{index}.example",
            ascii_form=f"candidate-{index}.example",
            registrable=f"candidate-{index}.example",
            technique="suffix_addition", rule="append_token",
            importance="Low", weight=30, provenance={"source": "permutation"},
            verification=VerificationSchema(
                observation="GENERATED_ONLY",
                disposition="DISCOVERY_CANDIDATE",
                eligible=False,
            ),
        )
        for index in range(3)
    ]
    results.discovery_candidates_total = 9
    client.portal.call(_persist, scan_id, org_id, results)

    loaded = client.portal.call(_load_results, scan_id, org_id)
    assert len(loaded.discovery_candidates) == 3
    assert loaded.discovery_candidates_total == 9
    assert loaded.discovery_candidates_total_is_exact is True
    assert loaded.tiers == {"LOW": 1}  # candidates never inflate risk-tier totals
