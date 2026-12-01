import uuid
from types import SimpleNamespace

import pytest

from core import ai_analyst
from core.org_ai.config import OrgAiDenied
from core.ai_provider import ProviderReply


@pytest.mark.asyncio
async def test_real_transport_denied_before_provider_on_disabled_organization(monkeypatch):
    invoked = []

    class Resolver:
        def __init__(self, **kwargs):
            pass

        async def resolve(self, org, *, db, actor_id):
            invoked.append("resolver")
            raise OrgAiDenied("organization_ai_disabled")

    def provider(*args, **kwargs):
        invoked.append("provider")
        raise AssertionError("provider must not be reached")

    async def pre_provider(outcome):
        invoked.append(outcome)

    monkeypatch.setattr(ai_analyst, "OrgAiResolver", Resolver, raising=False)
    monkeypatch.setattr(ai_analyst, "_generate_once", provider)
    ledger = SimpleNamespace(
        org_ai_required=True, organization_id=uuid.uuid4(), user_id=uuid.uuid4(),
        manager=object(), tenant=SimpleNamespace(db=object()), pre_provider=pre_provider,
    )
    with pytest.raises(ai_analyst.AiConfigurationError):
        await ai_analyst._generate("system", "fixture", json_mode=True, ledger=ledger)
    assert invoked == ["resolver", "not_configured"]


@pytest.mark.asyncio
async def test_real_transport_uses_only_each_organizations_byok_key(monkeypatch):
    a, b = uuid.uuid4(), uuid.uuid4()
    keys = {a: "fake-org-a-credential", b: "fake-org-b-credential"}
    invoked = []

    class Resolver:
        def __init__(self, **kwargs):
            pass

        async def resolve(self, org, *, db, actor_id):
            return SimpleNamespace(
                credential=keys[org], provider_id="gemini", model_id="gemini-4-hydrogen",
                mode="BYOK", safe_metadata=lambda: {
                    "mode": "BYOK", "provider": "gemini",
                    "model": "gemini-4-hydrogen", "config_version": 3,
                    "funding": "org_byok",
                },
            )

    def provider(model, system, prompt, *, json_mode, api_key):
        invoked.append((model, api_key))
        return ProviderReply('{"answer":"fixture"}')

    monkeypatch.setattr(ai_analyst, "OrgAiResolver", Resolver)
    monkeypatch.setattr(ai_analyst, "_generate_once", provider)
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)

    for org in (a, b):
        attempt = SimpleNamespace(completed_at=None, usage=None, status="started")

        class Ledger:
            org_ai_required = True
            organization_id = org
            user_id = uuid.uuid4()
            manager = object()
            tenant = SimpleNamespace(db=object())

            async def start_attempt(self, provider_id, model_id):
                return attempt

            async def finalize(self, succeeded):
                assert succeeded

        text, model, label = await ai_analyst._generate(
            "system", "fixture", json_mode=True, ledger=Ledger(),
        )
        assert text == '{"answer":"fixture"}' and model == "gemini-4-hydrogen"
    assert invoked == [("gemini-4-hydrogen", keys[a]), ("gemini-4-hydrogen", keys[b])]


@pytest.mark.asyncio
async def test_byok_unavailable_model_never_falls_back_to_managed(monkeypatch):
    invoked = []

    class Resolver:
        def __init__(self, **kwargs):
            pass

        async def resolve(self, org, *, db, actor_id):
            return SimpleNamespace(
                credential="fake-byok-only", provider_id="gemini",
                model_id="gemini-4-hydrogen", mode="BYOK",
                safe_metadata=lambda: {"mode": "BYOK", "config_version": 1,
                                       "funding": "org_byok"},
            )

    def provider(model, system, prompt, *, json_mode, api_key):
        invoked.append((model, api_key))
        raise ai_analyst.AiUpstreamError(404, "provider request rejected")

    class Ledger:
        org_ai_required = True
        organization_id = uuid.uuid4()
        user_id = uuid.uuid4()
        manager = object()
        tenant = SimpleNamespace(db=object())

        async def start_attempt(self, provider_id, model_id):
            return SimpleNamespace(status="started", failure_category=None,
                                   completed_at=None, usage=None)

        async def finalize(self, succeeded, category):
            assert not succeeded

    monkeypatch.setattr(ai_analyst, "OrgAiResolver", Resolver)
    monkeypatch.setattr(ai_analyst, "_generate_once", provider)
    monkeypatch.setenv("GEMINI_API_KEY", "fake-managed-do-not-use")
    monkeypatch.setenv("PROTEUS_AI_FALLBACK_MODEL", "gemini-3.1-flash-lite")
    with pytest.raises(ai_analyst.AiUpstreamError):
        await ai_analyst._generate("system", "fixture", json_mode=True, ledger=Ledger())
    assert invoked == [("gemini-4-hydrogen", "fake-byok-only")]
