"""CP4 RLS/role tests for scans, findings, clusters, summaries, URL history."""
from __future__ import annotations

import uuid
from datetime import datetime, timezone

import pytest
from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import create_async_engine

import app as app_module
from auth.service import create_user
from core.schemas import (
    CandidateSchema,
    ClusterSchema,
    FindingSchema,
    InspectionResultSchema,
    ScanRequest,
    ScanResults,
    Status,
    Tier,
    UrlInfrastructureSchema,
    UrlRegistrationSchema,
    UrlRiskEvaluation,
)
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


async def _owner_scalar(sql: str, params: dict | None = None):
    engine = create_async_engine(MIGRATION_URL)
    try:
        async with engine.connect() as connection:
            return (await connection.execute(text(sql), params or {})).scalar()
    finally:
        await engine.dispose()


async def _truncate_all() -> None:
    await _owner_execute(
        "TRUNCATE url_inspections, scan_summaries, scan_clusters, "
        "scan_findings, scans, organization_invitations, "
        "organization_memberships, organizations, password_reset_tokens, "
        "invitations, user_sessions, users CASCADE"
    )


async def _create_user(email: str) -> uuid.UUID:
    manager = app_module.app.state.db
    async with manager.session() as db:
        user = await create_user(db, email=email, password=PASSWORD)
        await db.commit()
        return user.id


async def _personal_org(user_id: uuid.UUID) -> uuid.UUID:
    manager = app_module.app.state.db
    async with manager.session() as db:
        await set_user_context(db, user_id)
        return (
            await db.execute(
                text(
                    "SELECT id FROM organizations "
                    "WHERE kind='personal' AND owner_user_id=:user"
                ),
                {"user": user_id},
            )
        ).scalar_one()


def _minimal_results(scan_id: uuid.UUID) -> ScanResults:
    candidate = CandidateSchema(
        domain="example.com",
        ascii_form="example.com",
        registrable="example.com",
        family="test",
        rule="test",
        technique="test",
        importance="Low",
        weight=10,
    )
    finding = FindingSchema(
        brand="example.com",
        candidate=candidate,
        tier=Tier.LOW,
        score=10,
        similarity_pct=20,
        mutation_type="Test",
        status=Status.FIXTURE,
    )
    cluster = ClusterSchema(
        ip="203.0.113.10",
        asn="AS64500",
        org="Test Org",
        country="US",
        role="hosting",
        members=[],
        threats=1,
        confidence=50,
        caveat="test",
    )
    return ScanResults(
        scan_id=scan_id,
        brand="example.com",
        scan_pass=1,
        online_enrich=False,
        inspect_websites=False,
        generated=1,
        tiers={"LOW": 1},
        impact={},
        findings=[finding],
        geo=[],
        clusters=[cluster],
        completed_at=datetime.now(timezone.utc),
    )


def _url_evaluation() -> UrlRiskEvaluation:
    now = datetime.now(timezone.utc)
    return UrlRiskEvaluation(
        url="https://example.com/",
        final_url="https://example.com/",
        hostname="example.com",
        registrable="example.com",
        risk_score=20,
        severity=Tier.LOW,
        confidence_score=50,
        confidence_level="medium",
        registration=UrlRegistrationSchema(),
        infrastructure=UrlInfrastructureSchema(),
        inspection=InspectionResultSchema(
            domain="example.com",
            url="https://example.com/",
            final_url="https://example.com/",
            timestamp=now,
            inspection_duration_ms=1,
        ),
        business_impact={},
        evaluated_at=now,
    )


async def _seed(user_id: uuid.UUID, org_id: uuid.UUID) -> uuid.UUID:
    manager = app_module.app.state.db
    async with manager.session() as db:
        await set_user_context(db, user_id)
        await set_organization_context(db, org_id)
        scan = await persistence_service.create_scan(
            db,
            organization_id=org_id,
            created_by_user_id=user_id,
            request=ScanRequest(brand="example.com"),
        )
        await db.commit()
        scan_id = scan.id
    async with manager.session() as db:
        await set_organization_context(db, org_id)
        claimed = await persistence_service.claim_scan(
            db,
            scan_id=scan_id,
            organization_id=org_id,
            worker_id="seed-worker",
            lease_seconds=120,
        )
        await db.commit()
        assert claimed is not None
    await persistence_service.persist_results(
        manager,
        scan_id=scan_id,
        organization_id=org_id,
        worker_id="seed-worker",
        results=_minimal_results(scan_id),
    )
    async with manager.session() as db:
        await set_organization_context(db, org_id)
        await persistence_service.persist_url_success(
            db,
            organization_id=org_id,
            created_by_user_id=user_id,
            evaluation=_url_evaluation(),
            max_bytes=1_048_576,
        )
        await db.commit()
    return scan_id


async def _scalar(
    user_id: uuid.UUID | None,
    org_id: uuid.UUID | None,
    sql: str,
    params: dict | None = None,
):
    manager = app_module.app.state.db
    async with manager.session() as db:
        if user_id is not None:
            await set_user_context(db, user_id)
        if org_id is not None:
            await set_organization_context(db, org_id)
        try:
            return (await db.execute(text(sql), params or {})).scalar()
        except DBAPIError:
            await db.rollback()
            raise


async def _rowcount(
    user_id: uuid.UUID | None,
    org_id: uuid.UUID | None,
    sql: str,
    params: dict | None = None,
) -> int:
    manager = app_module.app.state.db
    async with manager.session() as db:
        if user_id is not None:
            await set_user_context(db, user_id)
        if org_id is not None:
            await set_organization_context(db, org_id)
        result = await db.execute(text(sql), params or {})
        await db.commit()
        return result.rowcount


@pytest.fixture()
def client(monkeypatch):
    monkeypatch.setenv("PROTEUS_ENV", "test")
    monkeypatch.setenv("PROTEUS_COOKIE_SECURE", "false")
    monkeypatch.setenv("PROTEUS_ALLOWED_ORIGINS", "http://testserver")
    monkeypatch.setenv("PROTEUS_DATABASE_URL", APP_URL)
    monkeypatch.setenv("PROTEUS_MIGRATION_DATABASE_URL", MIGRATION_URL)
    command.upgrade(_alembic_config(), "head")
    with TestClient(app_module.app) as test_client:
        test_client.portal.call(_truncate_all)
        yield test_client


def _tenants(client: TestClient) -> dict[str, uuid.UUID | str]:
    a = client.portal.call(_create_user, "a@example.com")
    b = client.portal.call(_create_user, "b@example.com")
    a_org = client.portal.call(_personal_org, a)
    b_org = client.portal.call(_personal_org, b)
    a_scan = client.portal.call(_seed, a, a_org)
    b_scan = client.portal.call(_seed, b, b_org)
    return {
        "a": a,
        "b": b,
        "a_org": a_org,
        "b_org": b_org,
        "a_scan": str(a_scan),
        "b_scan": str(b_scan),
    }


def test_missing_context_sees_no_cp4_rows(client: TestClient) -> None:
    _tenants(client)
    for table in (
        "scans",
        "scan_findings",
        "scan_clusters",
        "scan_summaries",
        "url_inspections",
    ):
        assert client.portal.call(
            _scalar, None, None, f"SELECT count(*) FROM {table}"
        ) == 0, table


def test_user_context_scopes_scans_to_memberships(client: TestClient) -> None:
    ids = _tenants(client)
    a_scans = client.portal.call(
        _scalar, ids["a"], None, "SELECT array_agg(id) FROM scans"
    )
    assert uuid.UUID(ids["a_scan"]) in a_scans
    assert uuid.UUID(ids["b_scan"]) not in a_scans

    # Organization context without a matching active membership is insufficient
    # for scan rows: the SELECT policy requires the caller's membership.
    assert (
        client.portal.call(
            _scalar,
            ids["a"],
            ids["b_org"],
            "SELECT count(*) FROM scans WHERE id = :scan",
            {"scan": uuid.UUID(ids["b_scan"])},
        )
        == 0
    )


def test_tenant_context_scopes_children_and_wrong_context_is_blocked(
    client: TestClient,
) -> None:
    ids = _tenants(client)
    for table in (
        "scan_findings",
        "scan_clusters",
        "scan_summaries",
        "url_inspections",
    ):
        count = client.portal.call(
            _scalar,
            ids["a"],
            ids["a_org"],
            f"SELECT count(*) FROM {table} WHERE organization_id = :org",
            {"org": ids["a_org"]},
        )
        assert count >= 1, table
        assert (
            client.portal.call(
                _scalar,
                ids["a"],
                ids["b_org"],
                f"SELECT count(*) FROM {table} WHERE organization_id = :org",
                {"org": ids["b_org"]},
            )
            == 0
        ), table

    # Worker-style context (organization only, no user) is limited to the
    # explicitly set organization; it cannot see the other tenant.
    assert (
        client.portal.call(
            _scalar,
            None,
            ids["b_org"],
            "SELECT count(*) FROM scan_findings WHERE organization_id = :org",
            {"org": ids["b_org"]},
        )
        == 1
    )
    assert (
        client.portal.call(
            _scalar,
            None,
            ids["b_org"],
            "SELECT count(*) FROM scan_findings WHERE organization_id = :org",
            {"org": ids["a_org"]},
        )
        == 0
    )


def test_rls_flags_and_privileges(client: TestClient) -> None:
    ids = _tenants(client)
    flags = client.portal.call(
        _owner_scalar,
        "SELECT string_agg(relname || ':' || relrowsecurity || ':' || "
        "relforcerowsecurity, ',' ORDER BY relname) FROM pg_class c "
        "JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public' "
        "AND c.relname IN ('scans','scan_findings','scan_clusters',"
        "'scan_summaries','url_inspections')",
    )
    for table in (
        "scans",
        "scan_findings",
        "scan_clusters",
        "scan_summaries",
        "url_inspections",
    ):
        assert f"{table}:true:" in flags
    # FORCE applies to result tables; scans/url inspections rely on ENABLE
    # because the narrow SECURITY DEFINER maintenance functions run as owner.
    assert "scans:true:false" in flags
    assert "url_inspections:true:false" in flags
    assert "scan_findings:true:true" in flags
    assert "scan_clusters:true:true" in flags
    assert "scan_summaries:true:true" in flags

    role = client.portal.call(
        _owner_scalar,
        "SELECT rolsuper || ':' || rolbypassrls FROM pg_roles WHERE rolname=:role",
        {"role": APP_URL.split("://", 1)[1].split(":", 1)[0]},
    )
    assert role in {"false:false", "true:false"}
    assert (
        client.portal.call(
            _owner_scalar,
            "SELECT has_schema_privilege(:role, 'public', 'CREATE')",
            {"role": APP_URL.split("://", 1)[1].split(":", 1)[0]},
        )
        is False
    )

    with pytest.raises(DBAPIError):
        client.portal.call(
            _scalar,
            ids["a"],
            ids["a_org"],
            "ALTER TABLE scans DISABLE ROW LEVEL SECURITY",
        )


def test_cross_tenant_writes_and_deletes_are_blocked(client: TestClient) -> None:
    ids = _tenants(client)
    assert (
        client.portal.call(
            _rowcount,
            ids["a"],
            ids["a_org"],
            "DELETE FROM scan_findings WHERE organization_id = :org",
            {"org": ids["b_org"]},
        )
        == 0
    )
    assert (
        client.portal.call(
            _rowcount,
            ids["a"],
            ids["a_org"],
            "DELETE FROM scan_clusters WHERE organization_id = :org",
            {"org": ids["b_org"]},
        )
        == 0
    )
    assert (
        client.portal.call(
            _rowcount,
            ids["a"],
            ids["a_org"],
            "UPDATE scans SET brand='hijacked' WHERE id = :scan",
            {"scan": uuid.UUID(ids["b_scan"])},
        )
        == 0
    )
    with pytest.raises(DBAPIError):
        client.portal.call(
            _scalar,
            ids["a"],
            ids["a_org"],
            "INSERT INTO scan_findings "
            "(scan_id, organization_id, position, domain, ascii_form, registrable, "
            "tier, score, similarity_pct, status, payload) VALUES "
            "(:scan, :org, 99, 'x', 'x', 'x', 'LOW', 0, 0, 'FIXTURE', '{}')",
            {"scan": uuid.UUID(ids["b_scan"]), "org": ids["b_org"]},
        )
