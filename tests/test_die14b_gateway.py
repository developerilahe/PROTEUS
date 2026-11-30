import uuid
from types import SimpleNamespace

import pytest

from core.ai_provider import AIGateway, GatewayRequest, ProviderReply
from core.org_ai.config import OrgAiDenied


@pytest.mark.asyncio
async def test_gateway_rechecks_tenant_before_replay_and_provider_calls():
    calls = []
    org = uuid.uuid4()
    actor = uuid.uuid4()

    class Resolver:
        enabled = True

        async def resolve(self, org_id, *, db, actor_id):
            if not self.enabled:
                raise OrgAiDenied("organization_ai_disabled")
            assert org_id == org and actor_id == actor and db is not None
            return SimpleNamespace(
                credential="fake-tenant-key", provider_id="gemini",
                model_id="gemini-4-hydrogen",
                safe_metadata=lambda: {
                    "provider": "gemini", "model": "gemini-4-hydrogen",
                    "mode": "BYOK", "config_version": 2, "funding": "org_byok",
                },
            )

    async def provider(system, message, **kwargs):
        calls.append(kwargs["org_ai_credential"])
        return ProviderReply('{"answer":"fixture"}')

    resolver = Resolver()
    gateway = AIGateway(provider=provider, org_ai_resolver=resolver)
    request = GatewayRequest(operation="assistant", system="system", prompt="query",
                             tenant_id=org, actor_id=actor, org_ai_db=object())
    assert gateway.fingerprint(request) != gateway.fingerprint(
        GatewayRequest(operation="assistant", system="system", prompt="query",
                       tenant_id=uuid.uuid4(), actor_id=actor, org_ai_db=object())
    )
    first = await gateway.execute(request)
    assert first.provider_calls == 1 and calls == ["fake-tenant-key"]
    assert first.usage.ai_mode == "BYOK"
    resolver.enabled = False
    replay = await gateway.execute(request)
    assert replay.outcome == "denied" and replay.provider_calls == 0
    assert calls == ["fake-tenant-key"]


@pytest.mark.asyncio
async def test_provider_exception_does_not_expose_arbitrary_tenant_key():
    secret = "fake-opaque-test-credential"

    class Resolver:
        async def resolve(self, org_id, *, db, actor_id):
            return SimpleNamespace(
                credential=secret, provider_id="gemini", model_id="gemini-4-hydrogen",
                safe_metadata=lambda: {"provider": "gemini", "model": "gemini-4-hydrogen",
                                        "mode": "BYOK", "config_version": 1, "funding": "org_byok"},
            )

    async def provider(*args, **kwargs):
        raise RuntimeError("upstream rejected " + secret)

    gateway = AIGateway(provider=provider, org_ai_resolver=Resolver())
    result = await gateway.execute(GatewayRequest(
        operation="assistant", system="system", prompt="query",
        tenant_id=uuid.uuid4(), actor_id=uuid.uuid4(), org_ai_db=object(),
    ))
    assert result.outcome == "failed"
    assert secret not in repr(result)


@pytest.mark.asyncio
async def test_resolved_tenant_cannot_use_provider_without_selection_arguments():
    class Resolver:
        async def resolve(self, org_id, *, db, actor_id):
            return SimpleNamespace(
                mode="BYOK", credential="fake-byok-only",
                provider_id="gemini", model_id="gemini-4-hydrogen",
            )

    called = []

    async def provider(system, message, *, attempt_number, max_output_tokens):
        called.append(True)
        return ProviderReply("fixture")

    gateway = AIGateway(provider=provider, org_ai_resolver=Resolver())
    result = await gateway.execute(GatewayRequest(
        operation="assistant", system="system", prompt="query",
        tenant_id=uuid.uuid4(), actor_id=uuid.uuid4(), org_ai_db=object(),
    ))
    assert result.outcome == "denied" and result.provider_calls == 0
    assert not called
