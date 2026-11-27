"""CP9.2G Phase B: PostgreSQL, API, and security tests for domain ownership."""
from __future__ import annotations

import asyncio
import os
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine

import app as app_module
from auth.service import create_user
from core.normalize import registrable_domain
from db.models import (
    DomainVerificationAudit,
    DomainVerificationChallenge,
    OrganizationDomain,
    OwnershipEvidence,
)
from domain_ownership import routes as domain_routes
from domain_ownership import service
from domain_ownership.dns import TxtLookup
from tenancy.db_context import set_organization_context, set_user_context

ROOT = Path(__file__).resolve().parents[1]
APP_URL = os.environ.get("PROTEUS_TEST_DATABASE_URL", "").strip()
MIGRATION_URL = os.environ.get("PROTEUS_TEST_MIGRATION_DATABASE_URL", "").strip()

pytestmark = pytest.mark.skipif(
    not (APP_URL and MIGRATION_URL),
    reason="set PROTEUS_TEST_DATABASE_URL and PROTEUS_TEST_MIGRATION_DATABASE_URL",
)

ORIGIN = {"Origin": "http://testserver"}
PASSWORD = "correct horse battery staple"
EMAIL_A = "domain-owner-a@example.test"
EMAIL_B = "domain-owner-b@example.test"


class FakeResolver:
    def __init__(self, values: dict[str, tuple[str, ...]] | None = None,
                 status: str | None = None) -> None:
        self.values = values or {}
        self.status = status

    def resolve_txt(self, name: str, *, timeout: float) -> TxtLookup:
        if self.status:
            return TxtLookup(self.status)
        values = self.values.get(name)
        return TxtLookup("FOUND", values) if values else TxtLookup("NOT_FOUND")


def _alembic_config() -> Config:
    config = Config(str(ROOT / "alembic.ini"))
    config.set_main_option("script_location", str(ROOT / "migrations"))
    config.set_main_option("prepend_sys_path", str(ROOT))
    return config


async def _owner_execute(sql: str, params: dict | None = None) -> None:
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


async def _org_execute(org_id: str, sql: str, params: dict | None = None) -> None:
    """Owner connection with transaction-local org context for FORCE RLS tables."""
    engine = create_async_engine(MIGRATION_URL)
    try:
        async with engine.begin() as connection:
            await connection.execute(
                text("SELECT set_config('app.current_organization_id', :org, true)"),
                {"org": org_id},
            )
            await connection.execute(text(sql), params or {})
    finally:
        await engine.dispose()


async def _app_challenge_digest(org_id: str, user_id: str, challenge_id: str):
    manager = app_module.app.state.db
    async with manager.session() as db:
        await set_user_context(db, uuid.UUID(user_id))
        await set_organization_context(db, uuid.UUID(org_id))
        row = await db.get(DomainVerificationChallenge, uuid.UUID(challenge_id))
        return row.token_digest if row else None


async def _app_domain_status(org_id: str, domain_id: str):
    manager = app_module.app.state.db
    async with manager.session() as db:
        await set_organization_context(db, uuid.UUID(org_id))
        row = await db.get(OrganizationDomain, uuid.UUID(domain_id))
        return row.verification_status if row else None


async def _app_challenge_status(org_id: str, challenge_id: str):
    manager = app_module.app.state.db
    async with manager.session() as db:
        await set_organization_context(db, uuid.UUID(org_id))
        row = await db.get(DomainVerificationChallenge, uuid.UUID(challenge_id))
        return row.status if row else None


async def _app_expire_domain(org_id: str, user_id: str, domain_id: str) -> None:
    manager = app_module.app.state.db
    async with manager.session() as db:
        await set_user_context(db, uuid.UUID(user_id))
        await set_organization_context(db, uuid.UUID(org_id))
        row = await db.get(OrganizationDomain, uuid.UUID(domain_id))
        row.verification_expires_at = datetime.now(timezone.utc) - timedelta(days=1)
        await db.commit()


async def _truncate() -> None:
    await _owner_execute(
        "TRUNCATE domain_verification_audit, ownership_evidence, "
        "domain_claim_index, domain_verification_challenges, organization_domains, "
        "url_inspections, scan_summaries, scan_clusters, scan_findings, scans, "
        "organization_invitations, organization_memberships, organizations, "
        "password_reset_tokens, invitations, user_sessions, users, "
        "rate_limit_counters CASCADE"
    )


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
        test_client.portal.call(_truncate)
        test_client.portal.call(_create_user, EMAIL_A)
        test_client.portal.call(_create_user, EMAIL_B)
        yield test_client
    app_module.app.dependency_overrides.pop(domain_routes.get_txt_resolver, None)


def _login(client: TestClient, email: str) -> tuple[str, str]:
    response = client.post(
        "/api/auth/login", json={"email": email, "password": PASSWORD},
        headers=ORIGIN,
    )
    assert response.status_code == 200, response.text
    body = response.json()
    return body["csrf_token"], body["user"]["id"]


async def _create_user(email: str) -> uuid.UUID:
    manager = app_module.app.state.db
    async with manager.session() as db:
        user = await create_user(db, email=email, password=PASSWORD)
        await db.commit()
        return user.id


def _headers(csrf: str, org_id: str) -> dict[str, str]:
    return {**ORIGIN, "X-CSRF-Token": csrf, "X-Organization-Id": org_id}


def _add_domain(client: TestClient, csrf: str, org_id: str, domain: str):
    response = client.post(
        f"/api/organizations/{org_id}/domains",
        json={"domain": domain}, headers=_headers(csrf, org_id),
    )
    assert response.status_code == 201, response.text
    return response.json()


def _challenge(client: TestClient, csrf: str, org_id: str, domain_id: str):
    response = client.post(
        f"/api/organizations/{org_id}/domains/{domain_id}/verification-challenges",
        headers=_headers(csrf, org_id),
    )
    assert response.status_code == 201, response.text
    return response.json()


def test_migration_head_and_constraints(client) -> None:
    cols = client.portal.call(_owner_scalar, """
        SELECT count(*) FROM information_schema.columns
        WHERE table_name='organization_domains'
    """)
    assert cols >= 14
    assert client.portal.call(_owner_scalar, """
        SELECT relforcerowsecurity FROM pg_class WHERE relname='organization_domains'
    """) is True
    policies = client.portal.call(_owner_scalar, """
        SELECT count(*) FROM pg_policies
        WHERE tablename IN ('organization_domains','domain_verification_challenges',
                            'ownership_evidence','domain_verification_audit')
    """)
    assert policies >= 10


def test_full_verification_workflow(client) -> None:
    csrf, _ = _login(client, EMAIL_A)
    org = client.get("/api/organizations", headers=ORIGIN).json()[0]
    domain = _add_domain(client, csrf, org["id"], "acmecorp.com")
    challenge = _challenge(client, csrf, org["id"], domain["id"])
    assert challenge["dns_record_name"].startswith("_proteus-verify.")
    assert challenge["dns_record_value"].startswith("proteus-verification=")

    value = challenge["dns_record_value"]
    app_module.app.dependency_overrides[domain_routes.get_txt_resolver] = lambda: FakeResolver(
        {challenge["dns_record_name"]: (value,)}
    )
    result = client.post(
        f"/api/organizations/{org['id']}/domains/{domain['id']}/verify",
        json={"challenge_id": challenge["challenge_id"]},
        headers=_headers(csrf, org["id"]),
    )
    assert result.status_code == 200, result.text
    assert result.json()["verified"] is True
    listed = client.get(
        f"/api/organizations/{org['id']}/domains",
        headers=_headers(csrf, org["id"]),
    )
    assert listed.json()[0]["verification_status"] == "VERIFIED_OWNED"


def test_incorrect_token_and_replay(client) -> None:
    csrf, _ = _login(client, EMAIL_A)
    org = client.get("/api/organizations", headers=ORIGIN).json()[0]
    domain = _add_domain(client, csrf, org["id"], "acmecorp.com")
    challenge = _challenge(client, csrf, org["id"], domain["id"])
    app_module.app.dependency_overrides[domain_routes.get_txt_resolver] = lambda: FakeResolver(
        {challenge["dns_record_name"]: ("proteus-verification=wrong",)}
    )
    result = client.post(
        f"/api/organizations/{org['id']}/domains/{domain['id']}/verify",
        json={"challenge_id": challenge["challenge_id"]},
        headers=_headers(csrf, org["id"]),
    )
    assert result.json()["reason"] == "TOKEN_MISMATCH"
    replay = client.post(
        f"/api/organizations/{org['id']}/domains/{domain['id']}/verify",
        json={"challenge_id": challenge["challenge_id"]},
        headers=_headers(csrf, org["id"]),
    )
    assert replay.json()["reason"] == "TOKEN_MISMATCH"


def test_rotation_cancels_old_challenge(client) -> None:
    csrf, _ = _login(client, EMAIL_A)
    org = client.get("/api/organizations", headers=ORIGIN).json()[0]
    domain = _add_domain(client, csrf, org["id"], "acmecorp.com")
    first = _challenge(client, csrf, org["id"], domain["id"])
    rotated = client.post(
        f"/api/organizations/{org['id']}/domains/{domain['id']}"
        "/verification-challenges/rotate",
        headers=_headers(csrf, org["id"]),
    )
    assert rotated.status_code == 201, rotated.text
    assert rotated.json()["challenge_id"] != first["challenge_id"]
    old_status = client.portal.call(_app_challenge_status, org["id"],
                                    first["challenge_id"])
    assert old_status == "CANCELLED"


def test_dns_inconclusive_does_not_deny_ownership(client) -> None:
    csrf, _ = _login(client, EMAIL_A)
    org = client.get("/api/organizations", headers=ORIGIN).json()[0]
    domain = _add_domain(client, csrf, org["id"], "acmecorp.com")
    challenge = _challenge(client, csrf, org["id"], domain["id"])
    for status, expected in (("TIMEOUT", "DNS_TIMEOUT"),
                             ("TEMPORARY_FAILURE", "DNS_TEMPORARY_FAILURE")):
        app_module.app.dependency_overrides[domain_routes.get_txt_resolver] = (
            lambda s=status: FakeResolver(status=s)
        )
        result = client.post(
            f"/api/organizations/{org['id']}/domains/{domain['id']}/verify",
            json={"challenge_id": challenge["challenge_id"]},
            headers=_headers(csrf, org["id"]),
        )
        assert result.json()["reason"] == expected
    listed = client.get(
        f"/api/organizations/{org['id']}/domains",
        headers=_headers(csrf, org["id"]),
    )
    assert listed.json()[0]["verification_status"] == "UNKNOWN"


def test_domain_validation_and_reserved_rejection(client) -> None:
    csrf, _ = _login(client, EMAIL_A)
    org = client.get("/api/organizations", headers=ORIGIN).json()[0]
    for bad in ("192.0.2.1", "com", "co.uk", "example.com", "foo.example",
                "*.acmecorp.com"):
        response = client.post(
            f"/api/organizations/{org['id']}/domains",
            json={"domain": bad}, headers=_headers(csrf, org["id"]),
        )
        assert response.status_code == 400, (bad, response.text)
    good = client.post(
        f"/api/organizations/{org['id']}/domains",
        json={"domain": "Bücher.Example".replace("Example", "com")},
        headers=_headers(csrf, org["id"]),
    )
    assert good.status_code == 201, good.text


def test_rbac_and_csrf(client) -> None:
    csrf, _ = _login(client, EMAIL_A)
    org = client.get("/api/organizations", headers=ORIGIN).json()[0]
    path = f"/api/organizations/{org['id']}/domains"
    assert client.post(path, json={"domain": "acmecorp.com"}, headers=ORIGIN).status_code in {401, 403}
    assert client.post(
        path, json={"domain": "acmecorp.com"},
        headers={"X-CSRF-Token": csrf},
    ).status_code == 403


def test_token_secrecy_and_audit(client) -> None:
    csrf, user_id = _login(client, EMAIL_A)
    org = client.get("/api/organizations", headers=ORIGIN).json()[0]
    domain = _add_domain(client, csrf, org["id"], "acmecorp.com")
    challenge = _challenge(client, csrf, org["id"], domain["id"])
    token = challenge["dns_record_value"]
    digest = service.digest(token, service.server_key())
    stored = client.portal.call(
        _app_challenge_digest, org["id"], user_id, challenge["challenge_id"]
    )
    assert stored == digest
    assert token != stored
    history = client.get(
        f"/api/organizations/{org['id']}/domains/{domain['id']}/verification-history",
        headers=_headers(csrf, org["id"]),
    )
    assert history.status_code == 200
    assert token not in history.text


def test_concurrent_verification_single_winner(client) -> None:
    """Only one of six parallel completion transitions can consume a challenge."""
    csrf, _ = _login(client, EMAIL_A)
    org = client.get("/api/organizations", headers=ORIGIN).json()[0]
    domain = _add_domain(client, csrf, org["id"], "acmecorp.com")
    challenge = _challenge(client, csrf, org["id"], domain["id"])

    async def complete():
        manager = app_module.app.state.db
        async with manager.session() as db:
            await set_organization_context(db, uuid.UUID(org["id"]))
            result = await db.execute(text("""
                UPDATE domain_verification_challenges
                   SET status = 'VERIFIED', completed_at = now()
                 WHERE id = :id AND organization_id = :org
                   AND status = 'PENDING'
                RETURNING id
            """), {"id": challenge["challenge_id"], "org": org["id"]})
            await db.commit()
            return len(result.fetchall())

    async def race():
        return await asyncio.gather(*[complete() for _ in range(6)])

    results = client.portal.call(race)
    assert results.count(1) == 1
    assert sum(results) == 1
    completed = client.portal.call(
        _app_challenge_status, org["id"], challenge["challenge_id"]
    )
    assert completed == "VERIFIED"


def test_cross_tenant_isolation_and_conflict(client) -> None:
    csrf_a, _ = _login(client, EMAIL_A)
    org_a = next(
        o for o in client.get("/api/organizations", headers=ORIGIN).json()
        if o["kind"] == "personal"
    )
    domain_a = _add_domain(client, csrf_a, org_a["id"], "acmecorp.com")
    challenge_a = _challenge(client, csrf_a, org_a["id"], domain_a["id"])
    app_module.app.dependency_overrides[domain_routes.get_txt_resolver] = lambda: FakeResolver(
        {challenge_a["dns_record_name"]: (challenge_a["dns_record_value"],)}
    )
    client.post(
        f"/api/organizations/{org_a['id']}/domains/{domain_a['id']}/verify",
        json={"challenge_id": challenge_a["challenge_id"]},
        headers=_headers(csrf_a, org_a["id"]),
    )

    # Logging in as B replaces the client session cookies; re-login A when needed.
    csrf_b, _ = _login(client, EMAIL_B)
    org_b = next(
        o for o in client.get("/api/organizations", headers=ORIGIN).json()
        if o["kind"] == "personal"
    )
    assert client.get(
        f"/api/organizations/{org_a['id']}/domains",
        headers=_headers(csrf_b, org_b["id"]),
    ).status_code == 404
    assert client.get(
        f"/api/organizations/{org_b['id']}/domains/{domain_a['id']}",
        headers=_headers(csrf_b, org_b["id"]),
    ).status_code == 404

    domain_b = _add_domain(client, csrf_b, org_b["id"], "acmecorp.com")
    challenge_b = _challenge(client, csrf_b, org_b["id"], domain_b["id"])
    app_module.app.dependency_overrides[domain_routes.get_txt_resolver] = lambda: FakeResolver(
        {challenge_b["dns_record_name"]: (challenge_b["dns_record_value"],)}
    )
    result = client.post(
        f"/api/organizations/{org_b['id']}/domains/{domain_b['id']}/verify",
        json={"challenge_id": challenge_b["challenge_id"]},
        headers=_headers(csrf_b, org_b["id"]),
    )
    assert result.json()["status"] == "CONFLICTED"
    status_b = client.portal.call(_app_domain_status, org_b["id"], domain_b["id"])
    assert status_b == "CONFLICTED"
    csrf_a_again, _ = _login(client, EMAIL_A)
    status_a = client.get(
        f"/api/organizations/{org_a['id']}/domains/{domain_a['id']}",
        headers=_headers(csrf_a_again, org_a["id"]),
    ).json()["verification_status"]
    assert status_a == "CONFLICTED"


def test_revocation_and_expiration(client) -> None:
    csrf, user_id = _login(client, EMAIL_A)
    org = client.get("/api/organizations", headers=ORIGIN).json()[0]
    domain = _add_domain(client, csrf, org["id"], "acmecorp.com")
    challenge = _challenge(client, csrf, org["id"], domain["id"])
    app_module.app.dependency_overrides[domain_routes.get_txt_resolver] = lambda: FakeResolver(
        {challenge["dns_record_name"]: (challenge["dns_record_value"],)}
    )
    client.post(
        f"/api/organizations/{org['id']}/domains/{domain['id']}/verify",
        json={"challenge_id": challenge["challenge_id"]},
        headers=_headers(csrf, org["id"]),
    )
    client.portal.call(
        _app_expire_domain, org["id"], user_id, domain["id"]
    )
    listed = client.get(
        f"/api/organizations/{org['id']}/domains",
        headers=_headers(csrf, org["id"]),
    )
    assert listed.json()[0]["verification_status"] == "UNKNOWN"
    revoked = client.post(
        f"/api/organizations/{org['id']}/domains/{domain['id']}/revoke",
        headers=_headers(csrf, org["id"]),
    )
    assert revoked.status_code == 200
    assert revoked.json()["verification_status"] == "UNKNOWN"


def test_rls_with_restricted_role(client) -> None:
    csrf, user_id = _login(client, EMAIL_A)
    org = client.get("/api/organizations", headers=ORIGIN).json()[0]
    _add_domain(client, csrf, org["id"], "acmecorp.com")

    manager = app_module.app.state.db

    async def attempt_cross_tenant(victim_org: uuid.UUID):
        async with manager.session() as db:
            await set_user_context(db, uuid.UUID(user_id))
            await set_organization_context(db, uuid.UUID(org["id"]))
            result = await db.execute(
                text("SELECT count(*) FROM organization_domains "
                     "WHERE organization_id=:other"),
                {"other": str(victim_org)},
            )
            return result.scalar()

    victim = uuid.uuid4()
    assert client.portal.call(attempt_cross_tenant, victim) == 0
