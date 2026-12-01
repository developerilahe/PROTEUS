"""CP2 identity integration tests against real PostgreSQL."""
from __future__ import annotations

import re
from concurrent.futures import ThreadPoolExecutor

import pytest
from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine

import app as app_module
import auth.routes as auth_routes
from auth import rate_limit
from auth.passwords import hash_password, verify_password
from auth.service import create_invitation, create_user
from auth.tokens import hash_token
class AllowAllRateLimiter:
    async def allow(self, db, key: str) -> bool:
        return True


class RejectAfterRateLimiter:
    def __init__(self, limit: int) -> None:
        self.limit = limit
        self.counts: dict[str, int] = {}

    async def allow(self, db, key: str) -> bool:
        count = self.counts.get(key, 0) + 1
        self.counts[key] = count
        return count <= self.limit
from db.engine import DatabaseManager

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


class RecordingMailer:
    def __init__(self) -> None:
        self.messages: list[dict[str, str]] = []

    def send(self, *, to: str, subject: str, body: str) -> None:
        self.messages.append({"to": to, "subject": subject, "body": body})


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


async def _truncate_identity() -> None:
    await _owner_execute(
        "TRUNCATE password_reset_tokens, invitations, user_sessions, users CASCADE"
    )


async def _create_user_direct(email: str, password: str = PASSWORD):
    manager: DatabaseManager = app_module.app.state.db
    async with manager.session() as db:
        user = await create_user(db, email=email, password=password)
        await db.commit()
        return user


async def _create_invite(email: str) -> str:
    manager: DatabaseManager = app_module.app.state.db
    async with manager.session() as db:
        _invitation, token = await create_invitation(db, email=email)
        await db.commit()
        return token


def _clear_rate_limiters(monkeypatch, *, high: int = 10_000) -> None:
    monkeypatch.setattr(rate_limit, "LOGIN_ACCOUNT", AllowAllRateLimiter())
    monkeypatch.setattr(rate_limit, "LOGIN_IP", AllowAllRateLimiter())
    monkeypatch.setattr(rate_limit, "INVITATION_ACCEPT", AllowAllRateLimiter())
    monkeypatch.setattr(rate_limit, "RESET_REQUEST", AllowAllRateLimiter())
    monkeypatch.setattr(rate_limit, "RESET_CONFIRM", AllowAllRateLimiter())


@pytest.fixture()
def mailer(monkeypatch):
    recording = RecordingMailer()
    monkeypatch.setattr(auth_routes, "get_mailer", lambda settings: recording)
    return recording


@pytest.fixture()
def client(monkeypatch, mailer):
    monkeypatch.setenv("PROTEUS_ENV", "test")
    monkeypatch.setenv("PROTEUS_COOKIE_SECURE", "false")
    monkeypatch.setenv("PROTEUS_ALLOWED_ORIGINS", "http://testserver")
    monkeypatch.setenv("PROTEUS_PUBLIC_BASE_URL", "http://testserver")
    monkeypatch.setenv("PROTEUS_MAILER", "unconfigured")
    monkeypatch.setenv("PROTEUS_MIGRATION_DATABASE_URL", MIGRATION_URL)
    # The lifespan creates the engine on the TestClient portal loop. Setting the
    # URL here keeps every database call on that single loop.
    monkeypatch.setenv("PROTEUS_DATABASE_URL", APP_URL)
    _clear_rate_limiters(monkeypatch)
    command.upgrade(_alembic_config(), "head")
    with TestClient(app_module.app) as test_client:
        test_client.portal.call(_truncate_identity)
        yield test_client


def _login(client: TestClient, email: str, password: str = PASSWORD):
    return client.post(
        "/api/auth/login",
        json={"email": email, "password": password},
        headers=ORIGIN,
    )


def _accept(client: TestClient, token: str, email: str, password: str = PASSWORD):
    return client.post(
        "/api/auth/invitations/accept",
        json={
            "token": token,
            "email": email,
            "password": password,
            "display_name": "Test User",
        },
        headers=ORIGIN,
    )


def test_password_hashing_and_verification() -> None:
    hashed = hash_password(PASSWORD)
    assert hashed.startswith("$argon2id$")
    assert verify_password(PASSWORD, hashed) is True
    assert verify_password("wrong password", hashed) is False


def test_invitation_accept_login_me_logout(client: TestClient) -> None:
    token = client.portal.call(_create_invite, "person@example.com")
    accepted = _accept(client, token, "person@example.com")
    assert accepted.status_code == 201, accepted.text
    body = accepted.json()
    assert body["user"]["email"] == "person@example.com"
    assert body["csrf_token"]
    assert "password_hash" not in accepted.text
    assert "token_hash" not in accepted.text

    me = client.get("/api/auth/me")
    assert me.status_code == 200
    assert me.json()["user"]["email"] == "person@example.com"

    logout = client.post(
        "/api/auth/logout",
        headers={**ORIGIN, "X-CSRF-Token": body["csrf_token"]},
    )
    assert logout.status_code == 204
    assert client.get("/api/auth/me").status_code == 401


def test_unknown_email_and_wrong_password_are_generic(client: TestClient) -> None:
    client.portal.call(_create_user_direct, "known@example.com")
    unknown = _login(client, "missing@example.com", "not the password")
    wrong = _login(client, "known@example.com", "not the password")
    assert unknown.status_code == 401
    assert wrong.status_code == 401
    assert unknown.json()["detail"] == wrong.json()["detail"]


def test_password_hash_and_token_hash_are_stored_not_raw(client: TestClient) -> None:
    client.portal.call(_create_user_direct, "stored@example.com")
    assert _login(client, "stored@example.com").status_code == 200
    raw_session = client.cookies.get("proteus_session")
    assert raw_session

    async def inspect():
        manager: DatabaseManager = app_module.app.state.db
        async with manager.session() as db:
            user = (
                await db.execute(
                    text("SELECT password_hash FROM users WHERE email = :email"),
                    {"email": "stored@example.com"},
                )
            ).scalar_one()
            stored_tokens = (
                await db.execute(text("SELECT token_hash FROM user_sessions"))
            ).scalars().all()
            return user, stored_tokens

    password_hash, stored_tokens = client.portal.call(inspect)
    assert password_hash.startswith("$argon2id$")
    assert raw_session not in stored_tokens
    assert hash_token(raw_session) in stored_tokens


def test_login_rotates_session_and_revokes_old(client: TestClient) -> None:
    client.portal.call(_create_user_direct, "rotate@example.com")
    assert _login(client, "rotate@example.com").status_code == 200
    old_raw = client.cookies.get("proteus_session")
    assert old_raw
    assert _login(client, "rotate@example.com").status_code == 200
    new_raw = client.cookies.get("proteus_session")
    assert new_raw and new_raw != old_raw

    async def reason():
        manager: DatabaseManager = app_module.app.state.db
        async with manager.session() as db:
            return (
                await db.execute(
                    text(
                        "SELECT revoked_reason FROM user_sessions "
                        "WHERE token_hash = :hash"
                    ),
                    {"hash": hash_token(old_raw)},
                )
            ).scalar_one()

    assert client.portal.call(reason) == "login_rotation"


def test_expired_session_is_rejected(client: TestClient) -> None:
    client.portal.call(_create_user_direct, "expired@example.com")
    assert _login(client, "expired@example.com").status_code == 200
    client.portal.call(
        _owner_execute,
        "UPDATE user_sessions SET idle_expires_at = now() - interval '1 minute', "
        "expires_at = now() - interval '1 minute'",
    )
    assert client.get("/api/auth/me").status_code == 401


def test_invitation_is_email_bound_single_use_and_expirable(client: TestClient) -> None:
    token = client.portal.call(_create_invite, "bound@example.com")
    mismatch = _accept(client, token, "other@example.com")
    assert mismatch.status_code == 400

    accepted = _accept(client, token, "bound@example.com")
    assert accepted.status_code == 201
    reuse = _accept(client, token, "bound@example.com")
    assert reuse.status_code == 400

    expired_token = client.portal.call(_create_invite, "expired-invite@example.com")
    client.portal.call(
        _owner_execute,
        "UPDATE invitations SET expires_at = now() - interval '1 minute' "
        "WHERE email_normalized = :email",
        {"email": "expired-invite@example.com"},
    )
    assert _accept(client, expired_token, "expired-invite@example.com").status_code == 400


def test_concurrent_invitation_acceptance_creates_one_account(client: TestClient) -> None:
    token = client.portal.call(_create_invite, "race@example.com")

    def attempt() -> int:
        # Same client/event loop: two in-flight requests share the app's engine.
        return _accept(client, token, "race@example.com").status_code

    with ThreadPoolExecutor(max_workers=2) as pool:
        statuses = list(pool.map(lambda _: attempt(), range(2)))
    assert statuses.count(201) == 1
    assert all(code in {201, 400, 409} for code in statuses)

    async def count_users():
        manager: DatabaseManager = app_module.app.state.db
        async with manager.session() as db:
            return (
                await db.execute(
                    text("SELECT count(*) FROM users WHERE email = :email"),
                    {"email": "race@example.com"},
                )
            ).scalar_one()

    assert client.portal.call(count_users) == 1


def test_password_reset_revokes_sessions_and_is_single_use(
    client: TestClient, mailer: RecordingMailer
) -> None:
    client.portal.call(_create_user_direct, "reset@example.com")
    assert _login(client, "reset@example.com").status_code == 200
    assert client.get("/api/auth/me").status_code == 200

    requested = client.post(
        "/api/auth/password-reset/request",
        json={"email": "reset@example.com"},
        headers=ORIGIN,
    )
    assert requested.status_code == 202
    assert "token=" not in requested.text
    assert len(mailer.messages) == 1
    match = re.search(r"token=([A-Za-z0-9_\-]+)", mailer.messages[0]["body"])
    assert match
    assert "/reset-password#token=" in mailer.messages[0]["body"]
    reset_token = match.group(1)

    confirmed = client.post(
        "/api/auth/password-reset/confirm",
        json={"token": reset_token, "new_password": "a new secure password"},
        headers=ORIGIN,
    )
    assert confirmed.status_code == 204
    assert client.get("/api/auth/me").status_code == 401
    assert _login(client, "reset@example.com", PASSWORD).status_code == 401
    assert _login(client, "reset@example.com", "a new secure password").status_code == 200

    reuse = client.post(
        "/api/auth/password-reset/confirm",
        json={"token": reset_token, "new_password": "another secure password"},
        headers=ORIGIN,
    )
    assert reuse.status_code == 400


def test_password_reset_unknown_email_is_generic(
    client: TestClient, mailer: RecordingMailer
) -> None:
    response = client.post(
        "/api/auth/password-reset/request",
        json={"email": "nobody@example.com"},
        headers=ORIGIN,
    )
    assert response.status_code == 202
    assert mailer.messages == []

    invalid = client.post(
        "/api/auth/password-reset/confirm",
        json={"token": "x" * 32, "new_password": "a new secure password"},
        headers=ORIGIN,
    )
    assert invalid.status_code == 400


def test_expired_reset_token_is_rejected(
    client: TestClient, mailer: RecordingMailer
) -> None:
    client.portal.call(_create_user_direct, "expired-reset@example.com")
    assert _login(client, "expired-reset@example.com").status_code == 200
    assert (
        client.post(
            "/api/auth/password-reset/request",
            json={"email": "expired-reset@example.com"},
            headers=ORIGIN,
        ).status_code
        == 202
    )
    token = re.search(
        r"token=([A-Za-z0-9_\-]+)", mailer.messages[0]["body"]
    ).group(1)
    client.portal.call(
        _owner_execute,
        "UPDATE password_reset_tokens SET expires_at = now() - interval '1 minute'",
    )
    response = client.post(
        "/api/auth/password-reset/confirm",
        json={"token": token, "new_password": "a new secure password"},
        headers=ORIGIN,
    )
    assert response.status_code == 400


def test_csrf_and_origin_are_enforced(client: TestClient) -> None:
    client.portal.call(_create_user_direct, "csrf@example.com")
    login = _login(client, "csrf@example.com")
    csrf = login.json()["csrf_token"]

    assert (
        client.post("/api/auth/logout", headers=ORIGIN).status_code == 403
    )
    assert (
        client.post(
            "/api/auth/logout",
            headers={**ORIGIN, "X-CSRF-Token": "wrong"},
        ).status_code
        == 403
    )
    assert (
        client.post(
            "/api/auth/logout",
            headers={**ORIGIN, "X-CSRF-Token": csrf},
        ).status_code
        == 204
    )

    assert (
        client.post(
            "/api/auth/login",
            json={"email": "csrf@example.com", "password": PASSWORD},
            headers={"Origin": "http://evil.example"},
        ).status_code
        == 403
    )
    assert (
        client.post(
            "/api/auth/login",
            json={"email": "csrf@example.com", "password": PASSWORD},
        ).status_code
        == 403
    )


def test_cookie_flags(client: TestClient) -> None:
    client.portal.call(_create_user_direct, "cookie@example.com")
    response = _login(client, "cookie@example.com")
    cookies = response.headers.get_list("set-cookie")
    session = next(c for c in cookies if c.startswith("proteus_session="))
    csrf = next(c for c in cookies if c.startswith("proteus_csrf="))
    assert "HttpOnly" in session
    assert "Path=/" in session
    assert "SameSite=lax" in session
    assert "HttpOnly" not in csrf


def test_login_rate_limit(client: TestClient, monkeypatch) -> None:
    monkeypatch.setattr(
        rate_limit, "LOGIN_ACCOUNT", RejectAfterRateLimiter(2)
    )
    client.portal.call(_create_user_direct, "limited@example.com")
    assert _login(client, "limited@example.com", "wrong one").status_code == 401
    assert _login(client, "limited@example.com", "wrong two").status_code == 401
    assert _login(client, "limited@example.com", "wrong three").status_code == 429


def test_unauthenticated_and_validation(client: TestClient) -> None:
    assert client.get("/api/auth/me").status_code == 401
    assert client.post("/api/auth/logout", headers=ORIGIN).status_code == 401
    assert _login(client, "not-an-email", "x").status_code == 401
    short = client.post(
        "/api/auth/invitations/accept",
        json={
            "token": "x" * 32,
            "email": "short@example.com",
            "password": "short",
        },
        headers=ORIGIN,
    )
    assert short.status_code == 422


def test_sensitive_values_not_in_logs(client: TestClient, caplog) -> None:
    caplog.set_level("DEBUG")
    client.portal.call(_create_user_direct, "logs@example.com")
    _login(client, "logs@example.com", "wrong password value")
    client.post(
        "/api/auth/password-reset/request",
        json={"email": "logs@example.com"},
        headers=ORIGIN,
    )
    assert "wrong password value" not in caplog.text
    assert "token=" not in caplog.text
