"""CP3 tenancy API and lifecycle tests against real PostgreSQL."""
from __future__ import annotations

import re
import uuid
from concurrent.futures import ThreadPoolExecutor

import pytest
from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine

import app as app_module
import auth.routes as auth_routes
import tenancy.routes as tenancy_routes
from auth import rate_limit as auth_rate_limit
from auth.passwords import hash_password
from auth.service import create_user
from core.ratelimit import SlidingWindowLimiter
from db.models import OrganizationMembership
from tenancy import rate_limit as tenancy_rate_limit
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
ACCEPT_PATH = "/api/organization-invitations/accept"


class RecordingMailer:
    def __init__(self) -> None:
        self.messages: list[dict[str, str]] = []

    def send(self, *, to: str, subject: str, body: str) -> None:
        self.messages.append({"to": to, "subject": subject, "body": body})

    def token(self) -> str:
        match = re.search(r"invite=([A-Za-z0-9_\-]+)", self.messages[-1]["body"])
        assert match, self.messages[-1]["body"]
        return match.group(1)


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
        "TRUNCATE organization_invitations, organization_memberships, "
        "organizations, password_reset_tokens, invitations, user_sessions, "
        "users CASCADE"
    )


async def _create_user(email: str, display_name: str | None = None):
    manager = app_module.app.state.db
    async with manager.session() as db:
        user = await create_user(
            db, email=email, password=PASSWORD, display_name=display_name
        )
        await db.commit()
        return user.id


async def _add_member_owner(
    org_id: uuid.UUID, user_id: uuid.UUID, role: str
) -> None:
    # Memberships are ENABLEd, not FORCEd, so the migration owner can seed test
    # fixtures. Application traffic always uses the app role.
    await _owner_execute(
        "INSERT INTO organization_memberships "
        "(organization_id, user_id, role, status) "
        "VALUES (:org, :user, :role, 'active') "
        "ON CONFLICT (organization_id, user_id) "
        "DO UPDATE SET role = EXCLUDED.role, status = 'active'",
        {"org": org_id, "user": user_id, "role": role},
    )


async def _scoped_scalar(
    user_id: uuid.UUID,
    organization_id: uuid.UUID | None,
    sql: str,
    params: dict | None = None,
):
    manager = app_module.app.state.db
    async with manager.session() as db:
        await set_user_context(db, user_id)
        if organization_id is not None:
            await set_organization_context(db, organization_id)
        return (await db.execute(text(sql), params or {})).scalar()


async def _expire_invitation(
    invitation_id: uuid.UUID,
    organization_id: uuid.UUID,
    actor_id: uuid.UUID,
) -> None:
    manager = app_module.app.state.db
    async with manager.session() as db:
        await set_user_context(db, actor_id)
        await set_organization_context(db, organization_id)
        await db.execute(
            text(
                "UPDATE organization_invitations "
                "SET expires_at = now() - interval '1 minute' WHERE id = :id"
            ),
            {"id": invitation_id},
        )
        await db.commit()


def _clear_rate_limits(monkeypatch) -> None:
    high = 100_000
    for name in (
        "LOGIN_ACCOUNT",
        "LOGIN_IP",
        "INVITATION_ACCEPT",
        "RESET_REQUEST",
        "RESET_CONFIRM",
    ):
        monkeypatch.setattr(
            auth_rate_limit, name, SlidingWindowLimiter(high, 3600)
        )
    for name in (
        "ORGANIZATION_CREATE",
        "INVITATION_CREATE",
        "INVITATION_ACCEPT",
    ):
        monkeypatch.setattr(
            tenancy_rate_limit, name, SlidingWindowLimiter(high, 3600)
        )


@pytest.fixture()
def mailer(monkeypatch):
    recording = RecordingMailer()
    monkeypatch.setattr(tenancy_routes, "get_mailer", lambda settings: recording)
    return recording


@pytest.fixture()
def client(monkeypatch, mailer):
    monkeypatch.setenv("PROTEUS_ENV", "test")
    monkeypatch.setenv("PROTEUS_COOKIE_SECURE", "false")
    monkeypatch.setenv("PROTEUS_ALLOWED_ORIGINS", "http://testserver")
    monkeypatch.setenv("PROTEUS_PUBLIC_BASE_URL", "http://testserver")
    monkeypatch.setenv("PROTEUS_MAILER", "unconfigured")
    monkeypatch.setenv("PROTEUS_MIGRATION_DATABASE_URL", MIGRATION_URL)
    monkeypatch.setenv("PROTEUS_DATABASE_URL", APP_URL)
    _clear_rate_limits(monkeypatch)
    command.upgrade(_alembic_config(), "head")
    with TestClient(app_module.app) as test_client:
        test_client.portal.call(_truncate_all)
        yield test_client


def _login(client: TestClient, email: str) -> str:
    response = client.post(
        "/api/auth/login",
        json={"email": email, "password": PASSWORD},
        headers=ORIGIN,
    )
    assert response.status_code == 200, response.text
    return response.json()["csrf_token"]


def _headers(csrf: str) -> dict[str, str]:
    return {**ORIGIN, "X-CSRF-Token": csrf}


def _create_org(client: TestClient, csrf: str, name: str, slug: str | None = None):
    return client.post(
        "/api/organizations",
        json={"name": name, "slug": slug} if slug else {"name": name},
        headers=_headers(csrf),
    )


def _organizations(client: TestClient) -> list[dict]:
    response = client.get("/api/organizations")
    assert response.status_code == 200, response.text
    return response.json()


def _personal_org(client: TestClient) -> dict:
    return next(o for o in _organizations(client) if o["kind"] == "personal")


def _invite(
    client: TestClient,
    csrf: str,
    org_id: str,
    email: str,
    role: str = "member",
):
    return client.post(
        f"/api/organizations/{org_id}/invitations",
        json={"email": email, "role": role},
        headers=_headers(csrf),
    )


def _accept(client: TestClient, csrf: str, token: str):
    return client.post(ACCEPT_PATH, json={"token": token}, headers=_headers(csrf))


def _shared_org_with_roles(client: TestClient, users: dict[str, uuid.UUID]) -> dict:
    owner_csrf = _login(client, "owner@example.com")
    created = _create_org(client, owner_csrf, "Acme Security")
    assert created.status_code == 201, created.text
    org = created.json()
    client.portal.call(_add_member_owner, uuid.UUID(org["id"]), users["admin"], "admin")
    client.portal.call(_add_member_owner, uuid.UUID(org["id"]), users["member"], "member")
    client.portal.call(_add_member_owner, uuid.UUID(org["id"]), users["viewer"], "viewer")
    return org


def _seed_matrix_users(client: TestClient) -> dict[str, uuid.UUID]:
    return {
        "owner": client.portal.call(_create_user, "owner@example.com", "Owner"),
        "admin": client.portal.call(_create_user, "admin@example.com", "Admin"),
        "member": client.portal.call(_create_user, "member@example.com", "Member"),
        "viewer": client.portal.call(_create_user, "viewer@example.com", "Viewer"),
    }


def test_personal_workspace_is_created_and_isolated(client: TestClient) -> None:
    a = client.portal.call(_create_user, "a@example.com", "Alice")
    b = client.portal.call(_create_user, "b@example.com", "Bob")

    _login(client, "a@example.com")
    orgs = _organizations(client)
    assert len(orgs) == 1
    assert orgs[0]["kind"] == "personal"
    assert orgs[0]["role"] == "owner"
    assert orgs[0]["owner_user_id"] == str(a)

    b_org_id = client.portal.call(
        _scoped_scalar,
        b,
        None,
        "SELECT id::text FROM organizations WHERE kind='personal'",
    )
    assert b_org_id

    csrf = _login(client, "a@example.com")
    assert client.get(f"/api/organizations/{b_org_id}").status_code == 404
    assert (
        client.patch(
            f"/api/organizations/{b_org_id}",
            json={"name": "Stolen"},
            headers=_headers(csrf),
        ).status_code
        == 404
    )
    assert (
        client.get(f"/api/organizations/{b_org_id}/members").status_code == 404
    )


def test_organization_creation_slug_and_validation(client: TestClient) -> None:
    client.portal.call(_create_user, "owner@example.com", "Owner")
    client.portal.call(_create_user, "other@example.com", "Other")
    csrf = _login(client, "owner@example.com")

    created = _create_org(client, csrf, "Acme Security", "acme-security")
    assert created.status_code == 201, created.text
    body = created.json()
    assert body["kind"] == "shared"
    assert body["role"] == "owner"
    assert body["status"] == "active"

    orgs = _organizations(client)
    assert {o["kind"] for o in orgs} == {"personal", "shared"}

    other_csrf = _login(client, "other@example.com")
    duplicate = _create_org(client, other_csrf, "Other Acme", "acme-security")
    assert duplicate.status_code == 409

    csrf = _login(client, "owner@example.com")
    assert _create_org(client, csrf, "X").status_code == 422
    assert (
        client.post(
            "/api/organizations",
            json={"name": "Bad Slug", "slug": "Not-Lower"},
            headers=_headers(csrf),
        ).status_code
        == 422
    )


def test_invitation_acceptance_and_membership(
    client: TestClient, mailer: RecordingMailer
) -> None:
    client.portal.call(_create_user, "owner@example.com", "Owner")
    client.portal.call(_create_user, "member@example.com", "Member")
    owner_csrf = _login(client, "owner@example.com")
    org = _create_org(client, owner_csrf, "Acme").json()

    invited = _invite(client, owner_csrf, org["id"], "member@example.com", "member")
    assert invited.status_code == 201, invited.text
    assert invited.json()["status"] == "pending"
    assert invited.json()["dev_invitation_token"] is None
    token = mailer.token()

    member_csrf = _login(client, "member@example.com")
    accepted = _accept(client, member_csrf, token)
    assert accepted.status_code == 200, accepted.text
    assert accepted.json()["id"] == org["id"]
    assert accepted.json()["role"] == "member"

    members = client.get(f"/api/organizations/{org['id']}/members")
    assert members.status_code == 200
    assert {m["role"] for m in members.json()} == {"owner", "member"}

    replay = _accept(client, member_csrf, token)
    assert replay.status_code == 400

    owner_csrf = _login(client, "owner@example.com")
    duplicate = _invite(client, owner_csrf, org["id"], "member@example.com")
    assert duplicate.status_code == 409


def test_invitation_email_mismatch_expiry_revocation(
    client: TestClient, mailer: RecordingMailer
) -> None:
    owner_id = client.portal.call(_create_user, "owner@example.com", "Owner")
    client.portal.call(_create_user, "b@example.com", "B")
    client.portal.call(_create_user, "c@example.com", "C")
    owner_csrf = _login(client, "owner@example.com")
    org = _create_org(client, owner_csrf, "Acme").json()

    invited = _invite(client, owner_csrf, org["id"], "c@example.com")
    assert invited.status_code == 201
    token = mailer.token()

    b_csrf = _login(client, "b@example.com")
    mismatch = _accept(client, b_csrf, token)
    assert mismatch.status_code == 400
    assert mismatch.json()["detail"] == "Invitation is invalid or expired"

    owner_csrf = _login(client, "owner@example.com")
    expired = _invite(client, owner_csrf, org["id"], "expired@example.com")
    client.portal.call(
        _expire_invitation,
        uuid.UUID(expired.json()["id"]),
        uuid.UUID(org["id"]),
        owner_id,
    )
    client.portal.call(_create_user, "expired@example.com")
    expired_csrf = _login(client, "expired@example.com")
    expired_token = mailer.token()
    assert _accept(client, expired_csrf, expired_token).status_code == 400

    owner_csrf = _login(client, "owner@example.com")
    revoked = _invite(client, owner_csrf, org["id"], "revoked@example.com")
    revoked_id = revoked.json()["id"]
    revoke = client.delete(
        f"/api/organizations/{org['id']}/invitations/{revoked_id}",
        headers=_headers(owner_csrf),
    )
    assert revoke.status_code == 204
    client.portal.call(_create_user, "revoked@example.com")
    revoked_csrf = _login(client, "revoked@example.com")
    revoked_token = mailer.token()
    assert _accept(client, revoked_csrf, revoked_token).status_code == 400


def test_removed_member_can_be_reinvited(
    client: TestClient, mailer: RecordingMailer
) -> None:
    owner_id = client.portal.call(_create_user, "owner@example.com", "Owner")
    member_id = client.portal.call(_create_user, "member@example.com", "Member")
    owner_csrf = _login(client, "owner@example.com")
    org = _create_org(client, owner_csrf, "Acme").json()

    first = _invite(client, owner_csrf, org["id"], "member@example.com")
    assert first.status_code == 201
    member_csrf = _login(client, "member@example.com")
    assert _accept(client, member_csrf, mailer.token()).status_code == 200

    owner_csrf = _login(client, "owner@example.com")
    removed = client.delete(
        f"/api/organizations/{org['id']}/members/{member_id}",
        headers=_headers(owner_csrf),
    )
    assert removed.status_code == 204
    member_csrf = _login(client, "member@example.com")
    assert client.get(f"/api/organizations/{org['id']}").status_code == 404

    owner_csrf = _login(client, "owner@example.com")
    second = _invite(client, owner_csrf, org["id"], "member@example.com", "viewer")
    assert second.status_code == 201
    member_csrf = _login(client, "member@example.com")
    rejoined = _accept(client, member_csrf, mailer.token())
    assert rejoined.status_code == 200
    assert rejoined.json()["role"] == "viewer"

    count = client.portal.call(
        _owner_scalar,
        "SELECT count(*) FROM organization_memberships "
        "WHERE organization_id = :org AND status='active'",
        {"org": uuid.UUID(org["id"])},
    )
    assert count == 2
    assert owner_id != member_id


def test_member_and_viewer_are_read_only(client: TestClient) -> None:
    users = _seed_matrix_users(client)
    org = _shared_org_with_roles(client, users)

    for email in ("member@example.com", "viewer@example.com"):
        csrf = _login(client, email)
        assert client.get(f"/api/organizations/{org['id']}").status_code == 200
        assert (
            client.get(f"/api/organizations/{org['id']}/members").status_code == 200
        )
        assert _invite(client, csrf, org["id"], "x@example.com").status_code == 403
        assert (
            client.patch(
                f"/api/organizations/{org['id']}",
                json={"name": "Renamed"},
                headers=_headers(csrf),
            ).status_code
            == 403
        )
        assert (
            client.patch(
                f"/api/organizations/{org['id']}/members/{users['viewer']}",
                json={"role": "member"},
                headers=_headers(csrf),
            ).status_code
            == 403
        )
        assert (
            client.delete(
                f"/api/organizations/{org['id']}/members/{users['viewer']}",
                headers=_headers(csrf),
            ).status_code
            == 403
        )
        assert (
            client.post(
                f"/api/organizations/{org['id']}/transfer-ownership",
                json={"user_id": str(users["member"])},
                headers=_headers(csrf),
            ).status_code
            == 403
        )
        assert (
            client.post(
                f"/api/organizations/{org['id']}/deactivate",
                headers=_headers(csrf),
            ).status_code
            == 403
        )


def test_admin_permissions_and_limits(client: TestClient) -> None:
    users = _seed_matrix_users(client)
    org = _shared_org_with_roles(client, users)
    admin_csrf = _login(client, "admin@example.com")

    assert (
        client.patch(
            f"/api/organizations/{org['id']}",
            json={"name": "Acme Renamed"},
            headers=_headers(admin_csrf),
        ).status_code
        == 200
    )

    assert _invite(client, admin_csrf, org["id"], "new@example.com", "member").status_code == 201
    assert _invite(client, admin_csrf, org["id"], "boss@example.com", "admin").status_code == 403

    change = client.patch(
        f"/api/organizations/{org['id']}/members/{users['member']}",
        json={"role": "viewer"},
        headers=_headers(admin_csrf),
    )
    assert change.status_code == 200
    assert change.json()["role"] == "viewer"

    assert (
        client.patch(
            f"/api/organizations/{org['id']}/members/{users['member']}",
            json={"role": "admin"},
            headers=_headers(admin_csrf),
        ).status_code
        == 403
    )
    assert (
        client.patch(
            f"/api/organizations/{org['id']}/members/{users['owner']}",
            json={"role": "member"},
            headers=_headers(admin_csrf),
        ).status_code
        == 403
    )
    assert (
        client.patch(
            f"/api/organizations/{org['id']}/members/{users['admin']}",
            json={"role": "member"},
            headers=_headers(admin_csrf),
        ).status_code
        == 403
    )
    assert (
        client.patch(
            f"/api/organizations/{org['id']}/members/{users['member']}",
            json={"role": "owner"},
            headers=_headers(admin_csrf),
        ).status_code
        == 422
    )
    assert (
        client.delete(
            f"/api/organizations/{org['id']}/members/{users['member']}",
            headers=_headers(admin_csrf),
        ).status_code
        == 204
    )
    assert (
        client.delete(
            f"/api/organizations/{org['id']}/members/{users['owner']}",
            headers=_headers(admin_csrf),
        ).status_code
        == 403
    )
    assert (
        client.post(
            f"/api/organizations/{org['id']}/transfer-ownership",
            json={"user_id": str(users["admin"])},
            headers=_headers(admin_csrf),
        ).status_code
        == 403
    )
    assert (
        client.post(
            f"/api/organizations/{org['id']}/deactivate", headers=_headers(admin_csrf)
        ).status_code
        == 403
    )


def test_owner_transfer_and_last_owner_protection(client: TestClient) -> None:
    users = _seed_matrix_users(client)
    org = _shared_org_with_roles(client, users)
    owner_csrf = _login(client, "owner@example.com")

    assert (
        client.delete(
            f"/api/organizations/{org['id']}/members/{users['owner']}",
            headers=_headers(owner_csrf),
        ).status_code
        == 403
    )
    assert (
        client.patch(
            f"/api/organizations/{org['id']}/members/{users['owner']}",
            json={"role": "admin"},
            headers=_headers(owner_csrf),
        ).status_code
        == 403
    )
    assert (
        client.patch(
            f"/api/organizations/{org['id']}/members/{users['admin']}",
            json={"role": "owner"},
            headers=_headers(owner_csrf),
        ).status_code
        == 422
    )

    transfer = client.post(
        f"/api/organizations/{org['id']}/transfer-ownership",
        json={"user_id": str(users["admin"])},
        headers=_headers(owner_csrf),
    )
    assert transfer.status_code == 200, transfer.text
    assert transfer.json()["previous_owner"]["role"] == "admin"
    assert transfer.json()["new_owner"]["role"] == "owner"

    owners = client.portal.call(
        _owner_scalar,
        "SELECT count(*) FROM organization_memberships "
        "WHERE organization_id = :org AND role='owner' AND status='active'",
        {"org": uuid.UUID(org["id"])},
    )
    assert owners == 1

    # The previous owner is now an admin and can no longer transfer.
    assert (
        client.post(
            f"/api/organizations/{org['id']}/transfer-ownership",
            json={"user_id": str(users["member"])},
            headers=_headers(owner_csrf),
        ).status_code
        == 403
    )

    # The new owner can transfer back.
    admin_csrf = _login(client, "admin@example.com")
    back = client.post(
        f"/api/organizations/{org['id']}/transfer-ownership",
        json={"user_id": str(users["owner"])},
        headers=_headers(admin_csrf),
    )
    assert back.status_code == 200, back.text


def test_csrf_origin_and_authentication(client: TestClient) -> None:
    client.portal.call(_create_user, "owner@example.com")

    client.cookies.clear()
    assert client.get("/api/organizations").status_code == 401
    assert (
        client.post(
            "/api/organizations",
            json={"name": "No Session"},
            headers=ORIGIN,
        ).status_code
        == 401
    )

    csrf = _login(client, "owner@example.com")
    assert (
        client.post(
            "/api/organizations",
            json={"name": "No CSRF"},
            headers=ORIGIN,
        ).status_code
        == 403
    )
    assert (
        client.post(
            "/api/organizations",
            json={"name": "Evil Origin"},
            headers={**ORIGIN, "Origin": "http://evil.example"},
        ).status_code
        == 403
    )
    assert (
        client.post(
            "/api/organizations",
            json={"name": "Wrong CSRF"},
            headers={**ORIGIN, "X-CSRF-Token": "wrong"},
        ).status_code
        == 403
    )
    assert _create_org(client, csrf, "Legitimate Org").status_code == 201


def test_cross_tenant_api_isolation(client: TestClient) -> None:
    client.portal.call(_create_user, "a@example.com", "A")
    client.portal.call(_create_user, "b@example.com", "B")
    a_csrf = _login(client, "a@example.com")
    org = _create_org(client, a_csrf, "A Corp").json()

    b_csrf = _login(client, "b@example.com")
    assert client.get(f"/api/organizations/{org['id']}").status_code == 404
    assert (
        client.patch(
            f"/api/organizations/{org['id']}",
            json={"name": "Taken"},
            headers=_headers(b_csrf),
        ).status_code
        == 404
    )
    assert (
        client.get(f"/api/organizations/{org['id']}/members").status_code == 404
    )
    assert _invite(client, b_csrf, org["id"], "b@example.com").status_code == 404
    assert (
        client.get(f"/api/organizations/{org['id']}/invitations").status_code == 404
    )
    assert (
        client.post(
            f"/api/organizations/{org['id']}/transfer-ownership",
            json={"user_id": str(uuid.uuid4())},
            headers=_headers(b_csrf),
        ).status_code
        == 404
    )
    assert (
        client.post(
            f"/api/organizations/{org['id']}/deactivate",
            headers=_headers(b_csrf),
        ).status_code
        == 404
    )
    assert client.get(f"/api/organizations/{uuid.uuid4()}").status_code == 404

    # B never sees A's organization in their list.
    b_orgs = _organizations(client)
    assert all(o["id"] != org["id"] for o in b_orgs)


def test_deactivation_revokes_access_and_invitations(
    client: TestClient, mailer: RecordingMailer
) -> None:
    owner_id = client.portal.call(_create_user, "owner@example.com")
    client.portal.call(_create_user, "new@example.com")
    owner_csrf = _login(client, "owner@example.com")
    org = _create_org(client, owner_csrf, "Closing Co").json()
    invited = _invite(client, owner_csrf, org["id"], "new@example.com")
    assert invited.status_code == 201
    token = mailer.token()

    deactivated = client.post(
        f"/api/organizations/{org['id']}/deactivate", headers=_headers(owner_csrf)
    )
    assert deactivated.status_code == 200
    assert deactivated.json()["status"] == "inactive"

    assert all(o["id"] != org["id"] for o in _organizations(client))
    assert client.get(f"/api/organizations/{org['id']}").status_code == 404
    assert (
        client.get(f"/api/organizations/{org['id']}/members").status_code == 404
    )

    new_csrf = _login(client, "new@example.com")
    assert _accept(client, new_csrf, token).status_code == 400

    status = client.portal.call(
        _scoped_scalar,
        owner_id,
        uuid.UUID(org["id"]),
        "SELECT status FROM organizations WHERE id = :id",
        {"id": uuid.UUID(org["id"])},
    )
    assert status == "inactive"


def test_personal_workspace_restrictions(client: TestClient) -> None:
    client.portal.call(_create_user, "owner@example.com")
    csrf = _login(client, "owner@example.com")
    personal = _personal_org(client)

    renamed = client.patch(
        f"/api/organizations/{personal['id']}",
        json={"name": "Renamed Personal"},
        headers=_headers(csrf),
    )
    assert renamed.status_code == 200
    assert renamed.json()["kind"] == "personal"

    assert _invite(client, csrf, personal["id"], "x@example.com").status_code == 403
    assert (
        client.post(
            f"/api/organizations/{personal['id']}/deactivate",
            headers=_headers(csrf),
        ).status_code
        == 403
    )
    owner_id = personal["owner_user_id"]
    assert (
        client.post(
            f"/api/organizations/{personal['id']}/transfer-ownership",
            json={"user_id": owner_id},
            headers=_headers(csrf),
        ).status_code
        == 403
    )
    assert (
        client.delete(
            f"/api/organizations/{personal['id']}/members/{owner_id}",
            headers=_headers(csrf),
        ).status_code
        == 403
    )


def test_dev_only_invitation_token(client: TestClient, monkeypatch) -> None:
    client.portal.call(_create_user, "owner@example.com")
    csrf = _login(client, "owner@example.com")
    org = _create_org(client, csrf, "Acme").json()

    monkeypatch.setenv("PROTEUS_ENV", "development")
    dev = _invite(client, csrf, org["id"], "dev@example.com")
    assert dev.status_code == 201
    assert dev.json()["dev_invitation_token"]
    assert dev.json()["dev_accept_url"].startswith("http://testserver/organizations#invite=")
    assert dev.json()["dev_invitation_token"] not in str(dev.headers)

    monkeypatch.setenv("PROTEUS_ENV", "production")
    monkeypatch.setenv("PROTEUS_COOKIE_SECURE", "false")
    prod = _invite(client, csrf, org["id"], "prod@example.com")
    assert prod.status_code == 201
    assert prod.json()["dev_invitation_token"] is None
    assert prod.json()["dev_accept_url"] is None


def test_concurrent_invitation_acceptance(
    client: TestClient, mailer: RecordingMailer
) -> None:
    client.portal.call(_create_user, "owner@example.com")
    client.portal.call(_create_user, "racer@example.com")
    owner_csrf = _login(client, "owner@example.com")
    org = _create_org(client, owner_csrf, "Race Org").json()
    assert _invite(client, owner_csrf, org["id"], "racer@example.com").status_code == 201
    token = mailer.token()

    racer_csrf = _login(client, "racer@example.com")

    def attempt() -> int:
        return _accept(client, racer_csrf, token).status_code

    with ThreadPoolExecutor(max_workers=2) as pool:
        statuses = list(pool.map(lambda _: attempt(), range(2)))
    assert statuses.count(200) == 1
    assert all(code in {200, 400, 409} for code in statuses)

    count = client.portal.call(
        _owner_scalar,
        "SELECT count(*) FROM organization_memberships "
        "WHERE organization_id = :org AND status='active'",
        {"org": uuid.UUID(org["id"])},
    )
    assert count == 2


def test_concurrent_ownership_transfer(client: TestClient) -> None:
    users = _seed_matrix_users(client)
    org = _shared_org_with_roles(client, users)
    owner_csrf = _login(client, "owner@example.com")

    def transfer(target: uuid.UUID) -> int:
        return client.post(
            f"/api/organizations/{org['id']}/transfer-ownership",
            json={"user_id": str(target)},
            headers=_headers(owner_csrf),
        ).status_code

    with ThreadPoolExecutor(max_workers=2) as pool:
        statuses = list(
            pool.map(transfer, [users["admin"], users["member"]])
        )
    assert statuses.count(200) == 1
    assert all(code in {200, 403, 409} for code in statuses)

    owners = client.portal.call(
        _owner_scalar,
        "SELECT count(*) FROM organization_memberships "
        "WHERE organization_id = :org AND role='owner' AND status='active'",
        {"org": uuid.UUID(org["id"])},
    )
    assert owners == 1


def test_unauthenticated_and_role_validation(client: TestClient) -> None:
    client.portal.call(_create_user, "owner@example.com")
    csrf = _login(client, "owner@example.com")
    org = _create_org(client, csrf, "Acme").json()

    assert (
        client.patch(
            f"/api/organizations/{org['id']}/members/{uuid.uuid4()}",
            json={"role": "owner"},
            headers=_headers(csrf),
        ).status_code
        == 422
    )
    assert _invite(client, csrf, org["id"], "x@example.com", "owner").status_code == 422
    assert (
        client.patch(
            f"/api/organizations/{org['id']}",
            json={},
            headers=_headers(csrf),
        ).status_code
        == 400
    )
