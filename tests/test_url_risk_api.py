"""URL risk evaluator: validation, signal assembly, and API contract.

All provider and browser work is injected so these tests are offline and
deterministic.
"""
from __future__ import annotations

import asyncio
from datetime import datetime, timezone

import pytest
from fastapi.testclient import TestClient

import app as app_module
from core.models import DnsFacts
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
from core.schemas import FormEvidenceSchema, InspectionResultSchema
from core.url_risk import UrlRiskError, _prepare, evaluate_url_risk


class FakeResolver:
    def __init__(self, facts: DnsFacts | None):
        self.facts = facts

    def resolve(self, domain: str, registrable: str):
        return self.facts, None


def live_facts(**overrides) -> DnsFacts:
    base = dict(
        a_records=("1.1.1.1",),
        mx_records=("10 mx.example.net",),
        ns_records=("ns1.example.net",),
        spf=None,
        dmarc=None,
        created_days_ago=5,
        registrar="Example Registrar",
        asn="AS64500",
        asn_org="Example Hosting",
        country="US",
        region="California",
        netblock="1.1.1.0/24",
        infra_role="VPS",
        rdns="host.example.net",
        abuse_contact="abuse@example.net",
        tls_issuer="Example CA",
        tls_subject="login.example.net",
        tls_not_before="2026-01-01T00:00:00+00:00",
        tls_not_after="2027-01-01T00:00:00+00:00",
        tls_fingerprint="AA:BB",
        source="LIVE PUBLIC",
        dns_status="resolved",
        observed_at=datetime.now(timezone.utc).isoformat(),
    )
    base.update(overrides)
    return DnsFacts(**base)


def inspection_with_login_form() -> InspectionResultSchema:
    return InspectionResultSchema(
        domain="login.example.net",
        url="http://login.example.net/verify-account",
        final_url="http://login.example.net/verify-account",
        title="Sign in",
        visible_text="",
        metadata={},
        brand_mentions=[],
        images=[],
        forms=[
            FormEvidenceSchema(
                form_index=0,
                form_type="login",
                action="https://collect.evil.example/post",
                external_destination=True,
                destination_domain="collect.evil.example",
            )
        ],
        redirects=[],
        screenshots={},
        errors=[],
        timestamp=datetime.now(timezone.utc),
        inspection_duration_ms=12,
    )


def run(coro):
    return asyncio.run(coro)


@pytest.mark.parametrize(
    "url",
    [
        "",
        "javascript:alert(1)",
        "file:///etc/passwd",
        "http://localhost/admin",
        "http://127.0.0.1/",
        "http://10.0.0.5/",
        "http://169.254.169.254/latest/meta-data/",
        "http://[::1]/",
    ],
)
def test_rejects_unsafe_or_empty_targets(url: str) -> None:
    with pytest.raises(UrlRiskError):
        _prepare(url)


def test_accepts_public_host_and_strips_userinfo() -> None:
    target, host, ascii_host, registrable, scheme, had_userinfo = _prepare(
        "http://user:pass@Example.COM/verify?next=https://evil.example"
    )
    assert target == "http://example.com/verify?next=https://evil.example"
    assert host == "example.com"
    assert ascii_host == "example.com"
    assert registrable == "example.com"
    assert scheme == "http"
    assert had_userinfo is True


def test_signal_assembly_and_contract() -> None:
    result = run(
        evaluate_url_risk(
            "http://login.example.net/verify-account",
            "example.com",
            resolver=FakeResolver(live_facts()),
            inspection=inspection_with_login_form(),
        )
    )
    keys = {s.key for s in result.signals}
    assert "insecure_http" in keys
    assert "url_lure_tokens" in keys
    assert "newly_registered_30d" in keys
    assert "weak_mail_auth" in keys
    assert "credential_form" in keys
    assert "external_form_action" in keys

    assert result.risk_score == min(100, sum(s.points for s in result.signals))
    assert result.severity in {"CRITICAL", "HIGH", "WATCH", "LOW"}
    assert result.confidence_level in {"HIGH", "MEDIUM", "LOW"}
    assert result.registration.created_days_ago == 5
    assert result.registration.registrar == "Example Registrar"
    assert result.infrastructure.country_name == "United States"
    # Legacy live-facts country is retained for compatibility but is not a
    # verified physical hosting location.
    assert result.infrastructure.country_basis == "LEGACY_UNVERIFIED"
    assert result.infrastructure.ips == ["1.1.1.1"]
    assert result.inspection.forms[0].form_type == "login"
    # Provenance must remain explicit on every signal.
    assert all(s.provenance for s in result.signals)


def test_missing_inspection_is_reported_not_treated_as_clean() -> None:
    result = run(
        evaluate_url_risk(
            "https://example.net/",
            None,
            resolver=FakeResolver(None),
            inspection=None,
        )
    )
    # No browser service injected -> the failure is surfaced as inspection errors.
    assert result.inspection.errors
    assert not any(s.key == "credential_form" for s in result.signals)


def test_endpoint_returns_contract_and_maps_validation_errors(monkeypatch) -> None:
    client = TestClient(app_module.app)

    async def fake_evaluate(url, brand=None, **kwargs):
        return await evaluate_url_risk(
            url,
            brand,
            resolver=FakeResolver(live_facts()),
            inspection=inspection_with_login_form(),
        )

    monkeypatch.setattr(app_module, "evaluate_url_risk", fake_evaluate)
    monkeypatch.setattr(app_module, "URL_RISK_LIMITER", AllowAllRateLimiter())

    ok = client.post(
        "/api/inspect-url",
        json={"url": "http://login.example.net/verify-account", "brand": "example.com"},
    )
    assert ok.status_code == 200, ok.text
    body = ok.json()
    assert body["hostname"] == "login.example.net"
    assert body["signals"]
    assert body["inspection"]["forms"][0]["form_type"] == "login"

    bad = client.post("/api/inspect-url", json={"url": "javascript:alert(1)"})
    assert bad.status_code == 422
    assert "http" in bad.json()["detail"].lower()


def test_private_resolved_addresses_are_not_echoed() -> None:
    result = run(
        evaluate_url_risk(
            "https://internal.example/",
            None,
            resolver=FakeResolver(
                live_facts(a_records=("10.0.0.5", "1.1.1.1"))
            ),
            inspection=inspection_with_login_form(),
        )
    )
    assert result.infrastructure.ips == ["1.1.1.1"]


def test_endpoint_rate_limit(monkeypatch) -> None:
    client = TestClient(app_module.app)

    async def fake_evaluate(url, brand=None, **kwargs):
        return await evaluate_url_risk(
            url, brand, resolver=FakeResolver(None), inspection=inspection_with_login_form()
        )

    monkeypatch.setattr(app_module, "evaluate_url_risk", fake_evaluate)
    monkeypatch.setattr(app_module, "URL_RISK_LIMITER", RejectAfterRateLimiter(2))

    payload = {"url": "https://example.net/"}
    assert client.post("/api/inspect-url", json=payload).status_code == 200
    assert client.post("/api/inspect-url", json=payload).status_code == 200
    assert client.post("/api/inspect-url", json=payload).status_code == 429
