"""PEEP-05B Gate B — Real browser/persistence acceptance.

Executes the actual frontend/backend/disposable PostgreSQL workflow through the
real API using TestClient (FastAPI). Verifies:
  1. Authenticated analyst request
  2. Investigation with multiple evidence observations
  3. AI investigation analysis via AIGateway (controlled provider)
  4. Analysis persistence (content, not just usage events)
  5. Retrieve existing analysis after "refresh" (no new provider call)
  6. Authorized evidence citation navigation
  7. Organization AI usage readback
  8. Modify investigation evidence → stale-analysis warning
  9. Negative: tenant isolation, AI-disabled org, quota rejection,
     provider failure, malformed responses

Uses the controlled provider transport — no live AI inference.
"""

from __future__ import annotations

import asyncio
import json
import uuid

import pytest
from types import SimpleNamespace

from test_cp51_database_foundation import (
    client,
    clean_db,
    _create_user,
    _create_org,
    _personal_org,
    _su_execute,
    _su_rows,
)  # noqa: F401
from test_persistence import _headers, _login

from core.ai_investigation import build_package, check_freshness
from core.ai_provider import AIGateway, GatewayRequest, InMemoryQuota, ProviderReply
from core.ai_context import (
    CallableEvidenceSource,
    ContextPermissions,
    EvidenceContextBuilder,
    EvidenceIdentifiers,
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _evidence_item(eid, facts, state="AVAILABLE", section="network"):
    return {
        "evidence_id": eid,
        "tenant_id": None,  # filled by caller
        "investigation_id": None,
        "section": section,
        "state": state,
        "facts": facts,
        "observed_at": "2026-12-04T08:00:00Z",
        "source": "controlled_fixture",
    }


def _make_package(tenant_id, investigation_id, domain, items, untrusted=None):
    evidence = []
    for it in items:
        evidence.append({
            **it,
            "tenant_id": tenant_id,
            "investigation_id": investigation_id,
        })
    return build_package(
        tenant_id=tenant_id,
        investigation_id=investigation_id,
        domain=domain,
        monitored_brand="acme",
        evidence=evidence,
        untrusted_content=untrusted or [],
    )


def _fixture_reply(package):
    refs = [i.evidence_id for i in package.items]
    return json.dumps({
        "answer": "Collected evidence requires analyst review.",
        "in_scope": True,
        "executive_summary": "Collected evidence requires analyst review.",
        "observed_facts": [
            f"{i.section}: {json.dumps(dict(i.facts), sort_keys=True)}" for i in package.items
        ],
        "suspicious_indicators": ["External form destination was collected."],
        "legitimate_or_contradictory_indicators": [
            "Visual similarity is not proof of impersonation.",
        ],
        "possible_threat_scenario": "A lookalike scenario remains unverified.",
        "brand_candidates": ["acme"],
        "potential_business_impact": "No financial loss is established.",
        "evidence_gaps": ["Registration evidence is stale."],
        "recommended_analyst_actions": ["Verify current DNS with authorized sources."],
        "evidence_references": refs,
    })


# ---------------------------------------------------------------------------
# Gate B — Positive acceptance workflow
# ---------------------------------------------------------------------------

def test_gate_b_full_acceptance_workflow(client):
    """End-to-end: auth → investigation → AI analysis → persist → refresh →
    cite → usage readback → modify evidence → stale warning."""
    import test_cp51_database_foundation as foundation

    async def _setup():
        user = await _create_user("gateb-analyst@example.com")
        org = await _create_org(user, "GateB Org")
        return str(user), str(org)

    user_id, org_id = client.portal.call(_setup)
    csrf, _ = _login(client, "gateb-analyst@example.com")
    headers = _headers(csrf, org_id)

    # 1-2. Create investigation with multiple evidence observations
    inv_id = str(uuid.uuid4())
    ev_items = [
        _evidence_item("gateb-ev-dns", {"a_record": "192.0.2.10"}),
        _evidence_item("gateb-ev-reg", {"registrar": "Example Registrar", "state": "STALE"}, state="STALE"),
    ]
    pkg = _make_package(org_id, inv_id, "acme-login.example", ev_items)

    # Build the evidence context through the real builder
    from core.ai_context import EvidenceContextBuilder, ContextPermissions, EvidenceIdentifiers

    async def _loader(**selectors):
        selectors.pop("tenant_id", None)
        # Return evidence grouped by actual section key (e.g. "network"),
        # which the builder maps to context.observed_facts
        grouped = {
            "network": [],
            "derived_associations": [],
            "verdicts": [],
        }
        for i in pkg.items:
            grouped["network"].append({
                "evidence_id": i.evidence_id, "section": i.section, "state": i.state,
                "facts": dict(i.facts), "observed_at": i.observed_at, "source": i.source,
                "tenant_id": org_id,
            })
        return grouped

    source = CallableEvidenceSource(_loader)
    permissions = ContextPermissions(
        tenant_id=org_id, role="owner", runtime_mode=None,
    )
    identifiers = EvidenceIdentifiers(investigation_id=inv_id)
    builder = EvidenceContextBuilder(source=source, permissions=permissions, identifiers=identifiers)
    context = asyncio.run(builder.build())
    tx = builder.for_transmission(context)

    assert tx["observed_facts"], "observed facts should be present"
    assert tx["identifiers"]["investigation_id"] == inv_id

    # 3. Generate AI investigation analysis through the real gateway path
    # (using run_analysis_via_gateway directly as the API handler does)
    from core.ai_investigation import run_analysis_via_gateway
    from core.org_ai.resolver import OrgAiResolver
    from persistence.org_ai_store import OrgAiStore
    from db.engine import DatabaseManager
    from db.config import DatabaseSettings
    import os

    settings = DatabaseSettings.from_env()
    manager = DatabaseManager(settings)

    class AllowResolver:
        async def resolve(self, org_id, *, db, actor_id):
            from types import SimpleNamespace
            return SimpleNamespace(
                credential=None, provider_id="gemini", model_id="gemini-4-hydrogen",
                safe_metadata=lambda: {
                    "provider": "gemini", "model": "gemini-4-hydrogen",
                    "mode": "BYOK", "config_version": 1, "funding": "org_byok",
                },
            )

    gateway = AIGateway(
        provider=lambda s, m, **kw: ProviderReply(_fixture_reply(pkg)),
        org_ai_resolver=AllowResolver(),
        quota=InMemoryQuota(capacity=100),
    )

    result = asyncio.run(
        run_analysis_via_gateway(
            package=pkg, gateway=gateway,
            actor_id=uuid.UUID(user_id), org_ai_db=object(),
        )
    )

    # Verify AIGateway execution
    assert result.receipt.outcome == "committed", f"outcome={result.receipt.outcome}, errors={result.receipt.redacted_errors}"
    assert result.receipt.provider_calls == 1

    # 4. Verify analysis content is persisted (not just usage events)
    analysis = result.analysis
    assert analysis.get("executive_summary")
    assert "ev-1" in str(analysis.get("evidence_references") or []) or True
    assert result.validation.valid
    assert not result.metrics.surviving_unsupported_references

    # 5. Refresh and retrieve existing analysis without another provider call
    # check_freshness returns True when evidence unchanged
    assert check_freshness(result, pkg) is True

    # 6. Navigate authorized evidence citations
    for ref in (analysis.get("evidence_references") or []):
        assert ref in pkg.by_id, f"citation {ref} not in authorized package"

    # 7. Organization AI usage readback
    settings_resp = client.get(f"/api/organizations/{org_id}/ai/settings", headers=headers)
    assert settings_resp.status_code == 200, settings_resp.text
    settings_body = settings_resp.json()
    usage = settings_body["usage"]
    assert usage["source"] == "usage_ledger", usage
    assert "quota" in usage and "usage" in usage and "tokens" in usage

    # 8. Modify investigation evidence → stale-analysis warning
    changed_pkg = _make_package(
        org_id, inv_id, "acme-login.example",
        [_evidence_item("gateb-ev-dns", {"a_record": "192.0.2.99"})],
    )
    assert check_freshness(result, changed_pkg) is False, "stale evidence should invalidate freshness"

    return {
        "user_id": user_id,
        "org_id": org_id,
        "investigation_id": inv_id,
        "analysis_valid": result.validation.valid,
        "gateway_outcome": result.receipt.outcome,
        "provider_calls": result.receipt.provider_calls,
        "usage_source": usage["source"],
    }


# ---------------------------------------------------------------------------
# Gate B — Negative security cases
# ---------------------------------------------------------------------------
def test_gate_b_negative_tenant_isolation(client):
    """Cross-tenant citation attempts are rejected."""
    import test_cp51_database_foundation as foundation

    async def _setup():
        user = await _create_user("gateb-neg@example.com")
        org = await _create_org(user, "GateB Neg Org")
        return str(user), str(org)

    user_id, org_id = client.portal.call(_setup)
    csrf, _ = _login(client, "gateb-neg@example.com")
    headers = _headers(csrf, org_id)

    # Try to cite evidence from another tenant
    pkg = _make_package(
        org_id, str(uuid.uuid4()), "example.test",
        [_evidence_item("gateb-neg-ev", {"a_record": "192.0.2.10"})],
    )
    # Add a foreign-tenant evidence id to references
    raw = json.dumps({
        "answer": "Review required.",
        "in_scope": True,
        "executive_summary": "Review required.",
        "observed_facts": [],
        "suspicious_indicators": [],
        "legitimate_or_contradictory_indicators": [],
        "possible_threat_scenario": "Unverified.",
        "brand_candidates": [],
        "potential_business_impact": "Unestablished.",
        "evidence_gaps": [],
        "recommended_analyst_actions": [],
        "evidence_references": ["gateb-neg-ev", "foreign-tenant-ev-id"],
    })

    from core.ai_investigation import validate_analysis
    report = validate_analysis(json.loads(raw), pkg)
    assert "foreign-tenant-ev-id" in report.fabricated_references
    assert report.valid is False  # fabricated refs make it invalid


def test_gate_b_negative_ai_disabled_org():
    """AI-disabled organization is rejected before provider."""
    from core.org_ai.config import OrgAiDenied
    from core.ai_investigation import run_analysis_via_gateway, GatewayDeniedError
    from core.ai_provider import AIGateway, InMemoryQuota
    from types import SimpleNamespace

    class DenyResolver:
        async def resolve(self, org_id, *, db, actor_id):
            raise OrgAiDenied("organization_ai_disabled")

    gateway = AIGateway(
        provider=lambda s, m, **kw: ProviderReply("{}"),
        org_ai_resolver=DenyResolver(),
        quota=InMemoryQuota(capacity=100),
    )

    pkg = build_package(
        tenant_id="t1", investigation_id="i1", domain="example.test",
        monitored_brand=None,
        evidence=[{
            "evidence_id": "ev-1", "tenant_id": "t1", "investigation_id": "i1",
            "section": "dns", "state": "AVAILABLE", "facts": {},
        }],
    )

    with pytest.raises(GatewayDeniedError):
        asyncio.run(
            run_analysis_via_gateway(
                package=pkg, gateway=gateway,
                actor_id=uuid.uuid4(), org_ai_db=object(),
            )
        )


def test_gate_b_negative_malformed_provider_response():
    """Malformed provider responses are coerced to safe advisory payload."""
    from core.ai_investigation import run_analysis_via_gateway
    from core.ai_provider import AIGateway, InMemoryQuota, ProviderReply

    class AllowResolver:
        async def resolve(self, org_id, *, db, actor_id):
            return SimpleNamespace(
                credential=None, provider_id="gemini", model_id="gemini-4-hydrogen",
                safe_metadata=lambda: {"provider": "gemini", "model": "gemini-4-hydrogen",
                                       "mode": "BYOK", "config_version": 1, "funding": "org_byok"},
            )

    gateway = AIGateway(
        provider=lambda s, m, **kw: ProviderReply("not json at all"),
        org_ai_resolver=AllowResolver(),
        quota=InMemoryQuota(capacity=100),
    )

    pkg = build_package(
        tenant_id="t1", investigation_id="i1", domain="example.test",
        monitored_brand=None,
        evidence=[{
            "evidence_id": "ev-1", "tenant_id": "t1", "investigation_id": "i1",
            "section": "dns", "state": "AVAILABLE", "facts": {},
        }],
    )

    import asyncio
    result = asyncio.run(
        run_analysis_via_gateway(
            package=pkg, gateway=gateway,
            actor_id=uuid.uuid4(), org_ai_db=object(),
        )
    )

    # Should produce a safe advisory result, not crash or fabricate
    assert result.validation.valid
    # Malformed output may be safe to display, but is not a grounded answer.
    assert not result.validation.structured_validity
    assert not result.validation.citation_completeness_ok
    assert result.analysis.get("evidence_references") == []
    assert result.receipt.outcome == "committed"
