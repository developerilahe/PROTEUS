"""Offline tests for organization AI credential encryption."""
import uuid
from types import SimpleNamespace

import pytest

from core.org_ai.crypto import (
    CredentialCrypto,
    CredentialIntegrityError,
    CredentialKeyConfigError,
)
from core.org_ai.config import OrgAiDenied
from core.org_ai.resolver import OrgAiResolver


def test_encrypt_binds_tenant_provider_and_reference_and_detects_tampering():
    crypto = CredentialCrypto({"v1": b"a" * 32}, "v1")
    org = uuid.uuid4()
    args = {"organization_id": org, "provider_id": "gemini", "credential_ref": "slot"}
    nonce, ciphertext, key_id = crypto.encrypt(**args, plaintext="fake-key-123456")
    assert b"fake-key-123456" not in ciphertext
    assert crypto.decrypt(**args, nonce=nonce, ciphertext=ciphertext, key_id=key_id) == "fake-key-123456"
    other = dict(args, organization_id=uuid.uuid4())
    with pytest.raises(CredentialIntegrityError):
        crypto.decrypt(**other, nonce=nonce, ciphertext=ciphertext, key_id=key_id)
    with pytest.raises(CredentialIntegrityError):
        crypto.decrypt(**dict(args, provider_id="other"), nonce=nonce,
                       ciphertext=ciphertext, key_id=key_id)
    with pytest.raises(CredentialIntegrityError):
        crypto.decrypt(**dict(args, credential_ref="other"), nonce=nonce,
                       ciphertext=ciphertext, key_id=key_id)
    with pytest.raises(CredentialIntegrityError):
        crypto.decrypt(**args, nonce=nonce, ciphertext=ciphertext[:-1] + bytes([ciphertext[-1] ^ 1]), key_id=key_id)


def test_key_rotation_and_missing_key_configuration_fail_closed():
    old = CredentialCrypto({"old": b"a" * 32}, "old")
    args = {"organization_id": uuid.uuid4(), "provider_id": "gemini", "credential_ref": "slot"}
    nonce, ciphertext, key_id = old.encrypt(**args, plaintext="fake-key-123456")
    rotating = CredentialCrypto({"old": b"a" * 32, "new": b"b" * 32}, "new")
    plaintext = rotating.decrypt(**args, nonce=nonce, ciphertext=ciphertext, key_id=key_id)
    new_nonce, new_ciphertext, new_key_id = rotating.encrypt(**args, plaintext=plaintext)
    assert new_key_id == "new"
    assert rotating.decrypt(**args, nonce=new_nonce, ciphertext=new_ciphertext, key_id=new_key_id) == plaintext
    with pytest.raises(CredentialKeyConfigError):
        CredentialCrypto.from_env({})


@pytest.mark.asyncio
async def test_managed_requires_explicit_server_opt_in(monkeypatch):
    org, actor = uuid.uuid4(), uuid.uuid4()
    record = SimpleNamespace(
        mode="MANAGED", provider_id="gemini", model_id="gemini-4-hydrogen",
        external_ai_authorized=True, version=1,
    )

    class Store:
        async def resolve_snapshot(self, _org, _actor):
            return "owner", record

    resolver = OrgAiResolver(store=Store(), managed_key_probe=lambda _: True)
    monkeypatch.delenv("PROTEUS_ORG_AI_MANAGED_ENABLED", raising=False)
    with pytest.raises(OrgAiDenied, match="managed_access_disabled"):
        await resolver.resolve(org, db=object(), actor_id=actor)
    monkeypatch.setenv("PROTEUS_ORG_AI_MANAGED_ENABLED", "true")
    assert (await resolver.resolve(org, db=object(), actor_id=actor)).funding == "managed"
