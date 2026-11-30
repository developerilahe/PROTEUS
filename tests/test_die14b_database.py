"""Disposable-only organization AI encryption, RLS and version integration."""
import asyncio
import os
import uuid

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool

from core.org_ai.config import OrgAiPermissionError, OrgAiStaleVersion
from core.org_ai.crypto import CredentialCrypto
from core.org_ai.resolver import OrgAiResolver
from persistence.org_ai_store import OrgAiStore


def _ready():
    if not os.environ.get("PROTEUS_TEST_DATABASE_URL"):
        return False
    try:
        from db_safety import verify_test_database
        return verify_test_database() == "B"
    except Exception:
        return False


pytestmark = pytest.mark.skipif(not _ready(), reason="requires verified disposable PostgreSQL")

ORG_A, ORG_B = uuid.uuid4(), uuid.uuid4()
USER_A, USER_B = uuid.uuid4(), uuid.uuid4()
KEY = "fake-only-die14b-secret"


def _sql(url, statement, params=None, tenant=None):
    engine = create_engine(url.replace("+asyncpg", "+psycopg"), poolclass=NullPool)
    try:
        with engine.begin() as connection:
            if tenant:
                connection.execute(
                    text("SELECT set_config('app.current_organization_id', :org, true)"),
                    {"org": str(tenant)},
                )
            result = connection.execute(text(statement), params or {})
            return list(result) if result.returns_rows else []
    finally:
        engine.dispose()


@pytest.fixture
def setup_orgs():
    owner = os.environ["PROTEUS_TEST_SUPERUSER_DATABASE_URL"]
    try:
        for org, user, label in ((ORG_A, USER_A, "a"), (ORG_B, USER_B, "b")):
            _sql(owner, "INSERT INTO public.users (id, email, email_normalized, password_hash) "
                 "VALUES (:id, :email, :email, 'fixture')",
                 {"id": str(user), "email": f"die14b-{label}-{user}@example.com"})
            _sql(owner, "INSERT INTO public.organizations "
                 "(id, name, slug, kind, owner_user_id, created_by_user_id) "
                 "VALUES (:id, :slug, :slug, 'personal', :user, :user)",
                 {"id": str(org), "slug": f"die14b-{label}-{str(org)[:8]}", "user": str(user)})
            _sql(owner, "INSERT INTO public.organization_memberships "
                 "(organization_id, user_id, role) VALUES (:org, :user, 'owner')",
                 {"org": str(org), "user": str(user)})
        yield
    finally:
        for org, user in ((ORG_A, USER_A), (ORG_B, USER_B)):
            _sql(owner, "DELETE FROM public.organization_memberships "
                 "WHERE organization_id = :id AND user_id = :user",
                 {"id": str(org), "user": str(user)})
            _sql(owner, "DELETE FROM public.organizations WHERE id = :id", {"id": str(org)})
            _sql(owner, "DELETE FROM public.users WHERE id = :id", {"id": str(user)})


@pytest.mark.asyncio
async def test_tenants_credentials_versions_and_revocation(setup_orgs, monkeypatch):
    url = os.environ["PROTEUS_TEST_DATABASE_URL"]
    engine = create_async_engine(url, poolclass=NullPool)
    sessions = async_sessionmaker(engine, expire_on_commit=False)
    store = OrgAiStore(sessions)
    crypto = CredentialCrypto({"v1": b"a" * 32, "v2": b"b" * 32}, "v1")
    try:
        for org, actor, secret in ((ORG_A, USER_A, KEY + "-a"), (ORG_B, USER_B, KEY + "-b")):
            version = await store.upsert_settings(
                org, actor, mode="BYOK", provider_id="gemini",
                model_id="gemini-4-hydrogen", external_ai_authorized=True, expected_version=0,
            )
            assert version == 1
            nonce, cipher, key_id = crypto.encrypt(
                organization_id=org, provider_id="gemini",
                credential_ref="slotref0001", plaintext=secret,
            )
            assert await store.set_credential(
                org, actor, credential_ref="slotref0001",
                nonce=nonce, ciphertext=cipher, key_id=key_id, expected_version=1,
            ) == 2
        assert await store.read(ORG_A, actor=USER_B) is None
        owner = os.environ["PROTEUS_TEST_SUPERUSER_DATABASE_URL"]
        rows = _sql(url, "SELECT count(*) FROM public.organization_ai_config", tenant=ORG_A)
        assert rows[0][0] == 1
        rows = _sql(owner, "SELECT credential_ciphertext FROM public.organization_ai_config "
                    "WHERE organization_id = :org", {"org": str(ORG_A)})
        assert KEY.encode() not in rows[0][0]
        monkeypatch.setenv("PROTEUS_ORG_AI_KEYS", __import__("json").dumps({
            "v1": __import__("base64").urlsafe_b64encode(b"a" * 32).decode(),
            "v2": __import__("base64").urlsafe_b64encode(b"b" * 32).decode(),
        }))
        monkeypatch.setenv("PROTEUS_ORG_AI_ACTIVE_KEY_ID", "v2")
        resolver = OrgAiResolver(store=store)
        for org, actor, expected in ((ORG_A, USER_A, KEY + "-a"), (ORG_B, USER_B, KEY + "-b")):
            resolved = await resolver.resolve(org, db=object(), actor_id=actor)
            assert resolved.credential == expected
        snapshot = await store.read(ORG_A, actor=USER_A)
        rotated_nonce, rotated_cipher, rotated_key = CredentialCrypto(
            {"v1": b"a" * 32, "v2": b"b" * 32}, "v2"
        ).encrypt(
            organization_id=ORG_A, provider_id="gemini",
            credential_ref=snapshot.credential_ref, plaintext=KEY + "-a",
        )
        assert await store.rotate_credential(
            ORG_A, USER_A, nonce=rotated_nonce, ciphertext=rotated_cipher,
            key_id=rotated_key, expected_version=2,
        ) == 3
        assert (await resolver.resolve(ORG_A, db=object(), actor_id=USER_A)).credential == KEY + "-a"
        with pytest.raises(OrgAiStaleVersion):
            await store.upsert_settings(
                ORG_A, USER_A, mode="DISABLED", provider_id=None, model_id=None,
                external_ai_authorized=False, expected_version=1,
            )
        audit_before = _sql(owner, "SELECT count(*) FROM public.organization_ai_config_audit "
                            "WHERE organization_id = :org", {"org": str(ORG_B)})[0][0]
        updates = await asyncio.gather(
            *(store.upsert_settings(
                ORG_B, USER_B, mode="BYOK", provider_id="gemini",
                model_id="gemini-4-hydrogen", external_ai_authorized=True,
                expected_version=2,
            ) for _ in range(2)),
            return_exceptions=True,
        )
        assert sum(value == 3 for value in updates if isinstance(value, int)) == 1
        assert sum(isinstance(value, OrgAiStaleVersion) for value in updates) == 1
        audit_after = _sql(owner, "SELECT count(*) FROM public.organization_ai_config_audit "
                           "WHERE organization_id = :org", {"org": str(ORG_B)})[0][0]
        assert audit_after == audit_before + 1
        assert await store.revoke_credential(ORG_A, USER_A, expected_version=3) == 4
        from core.org_ai.config import OrgAiDenied
        with pytest.raises(OrgAiDenied):
            await resolver.resolve(ORG_A, db=object(), actor_id=USER_A)
        assert (await resolver.resolve(ORG_B, db=object(), actor_id=USER_B)).credential == KEY + "-b"
        _sql(owner, "UPDATE public.organization_memberships SET role = 'admin' "
             "WHERE organization_id = :org AND user_id = :actor",
             {"org": str(ORG_B), "actor": str(USER_B)})
        with pytest.raises(OrgAiPermissionError):
            await store.upsert_settings(
                ORG_B, USER_B, mode="BYOK", provider_id="gemini",
                model_id="gemini-4-hydrogen", external_ai_authorized=False,
                expected_version=3,
            )
    finally:
        await engine.dispose()
