"""DIE-10 export-blocker regression and DIE-10 bounded follow-up tests.

Real application routes and exporters are exercised with controlled transports;
no live network, provider activation, promotion or scoring change is involved.

Root cause covered here: nested screenshot ``datetime`` values from a real
inspection reached ``json.dumps`` in ``export_json`` and raised ``TypeError``.
In the DIE-10 browser harness the resulting traceback filled the unread uvicorn
stdout pipe, blocking the event loop so CSV, takedown and liveness also timed
out. Exporting JSON with mode="json" projections removes the trigger.
"""
from __future__ import annotations

import json
import time
import uuid
from datetime import datetime, timezone
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

import app as app_module
from auth.deps import AuthContext, get_current_session
from core import exporters
from core.providers.enforcement import ProviderPolicyViolation
from core.schemas import (
    CandidateSchema,
    DnsFactsSchema,
    FindingSchema,
    InspectionResultSchema,
    ScreenshotRefSchema,
    Status,
    Tier,
    UnifiedAssessmentEnvelope,
)
from persistence.deps import get_scan_context_query

TENANT = "11111111-1111-1111-1111-111111111111"
FOREIGN = "22222222-2222-2222-2222-222222222222"
SCAN_ID = uuid.uuid4()
DOMAIN = "login.example-verify.test"
NOW = datetime(2026, 11, 30, 7, 33, 19, tzinfo=timezone.utc)


def _finding(*, with_inspection: bool = True, score: int = 5) -> FindingSchema:
    inspection = None
    if with_inspection:
        inspection = InspectionResultSchema(
            domain=DOMAIN,
            url=f"https://{DOMAIN}/",
            final_url=f"https://{DOMAIN}/",
            title="Sign in",
            forms=[],
            redirects=[],
            screenshots={
                "viewport": ScreenshotRefSchema(
                    kind="viewport", path="ref-viewport",
                    sha256="a" * 64, timestamp=NOW, width=1440, height=900,
                )
            },
            errors=[],
            timestamp=NOW,
            inspection_duration_ms=0,
        )
    return FindingSchema(
        brand="Example",
        candidate=CandidateSchema(
            domain=DOMAIN, ascii_form=DOMAIN, registrable="example-verify.test",
            family="typosquatting", rule="drop_char", technique="typo",
            importance="Medium", weight=10,
        ),
        facts=DnsFactsSchema(a_records=["203.0.113.7"]),
        signals=[],
        tier=Tier.LOW,
        score=score,
        similarity_pct=90,
        mutation_type="Character omission",
        status=Status.FIXTURE,
        inspection=inspection,
    )


def _envelope() -> UnifiedAssessmentEnvelope:
    return UnifiedAssessmentEnvelope.from_assessment(
        SimpleNamespace(
            policy_version="die10-unified-assessment-policy-v1",
            calibration_status="UNCALIBRATED_POLICY",
            threat_assessment="INSUFFICIENT_EVIDENCE",
            investigation_priority="ROUTINE",
            excluded_evidence=("obs-fixture-1",),
        ),
        context={"data_use_restrictions": ["NO_DERIVED_USE"]},
    )


def _client(monkeypatch, *, owner: bool = True):
    finding = _finding()
    finding.unified_assessment = _envelope()
    results = SimpleNamespace(findings=[finding], brand="Example", clusters=[])

    async def fake_auth():
        return AuthContext(
            user=SimpleNamespace(id=uuid.uuid4()),
            session=SimpleNamespace(csrf_token_hash="x"),
            settings=SimpleNamespace(
                csrf_cookie="c", session_cookie="s", allowed_origins=[]
            ),
        )

    async def fake_ctx():
        if not owner:
            raise __import__("fastapi").HTTPException(404, "Scan not found")
        return SimpleNamespace(
            scan=SimpleNamespace(
                id=SCAN_ID, status="completed",
                organization_id=uuid.UUID(TENANT if owner else FOREIGN),
                online_enrich=False, inspect_websites=True,
            ),
            db=None,
        )

    async def fake_results(db, scan):
        return results

    overrides = {
        get_current_session: fake_auth,
        get_scan_context_query: fake_ctx,
    }
    app_module.app.dependency_overrides.update(overrides)
    monkeypatch.setattr(app_module.persistence_service, "load_results", fake_results)

    client = TestClient(app_module.app, raise_server_exceptions=False)
    client.headers.update({"X-Organization-Id": TENANT if owner else FOREIGN})
    return client, results


@pytest.fixture
def controlled_client(monkeypatch):
    client, results = _client(monkeypatch)
    yield client, results
    app_module.app.dependency_overrides.clear()
    client.close()


def test_export_json_projects_nested_screenshot_datetimes():
    finding = _finding()
    payload = json.loads(exporters.export_json([finding], brand="Example"))
    inspection = payload["findings"][0]["inspection"]
    assert inspection["timestamp"].startswith("2026-11-30T07:33:19")
    assert inspection["screenshots"]["viewport"]["timestamp"].startswith(
        "2026-11-30T07:33:19"
    )
    assert isinstance(inspection["screenshots"]["viewport"]["path"], str)


def test_json_default_never_invents_a_value_for_unknown_objects():
    with pytest.raises(TypeError, match="not JSON serializable"):
        exporters._json_default(object())


def test_authenticated_exports_return_bounded_valid_responses(controlled_client):
    client, results = controlled_client
    started = time.monotonic()
    json_response = client.get(f"/api/export/json?scan_id={SCAN_ID}")
    csv_response = client.get(f"/api/export/csv?scan_id={SCAN_ID}")
    takedown = client.get(f"/api/takedown/{DOMAIN}?scan_id={SCAN_ID}")
    assert time.monotonic() - started < 5, "export path must not block"

    assert json_response.status_code == 200
    assert json_response.headers["content-type"].startswith("application/json")
    assert 0 < len(json_response.content) < 1_000_000
    document = json_response.json()
    assert document["count"] == 1
    assert document["findings"][0]["domain"] == DOMAIN
    assert document.get("durable_evidence_context", []) == []

    assert csv_response.status_code == 200
    assert csv_response.headers["content-type"].startswith("text/csv")
    assert 0 < len(csv_response.content) < 1_000_000
    assert csv_response.text.splitlines()[0].startswith("domain,")
    assert "unified_policy_version" in csv_response.text

    assert takedown.status_code == 200
    assert takedown.headers["content-type"].startswith("application/json")
    assert "PROTEUS TAKEDOWN REQUEST" in takedown.json()["report"]
    assert takedown.json()["misp"]["Event"]["info"]


def test_tenant_isolation_and_no_owner_identity_leak(monkeypatch):
    client, _ = _client(monkeypatch, owner=False)
    try:
        response = client.get(f"/api/export/json?scan_id={SCAN_ID}")
        assert response.status_code == 404
        assert TENANT not in response.text
        assert DOMAIN not in response.text
    finally:
        app_module.app.dependency_overrides.clear()
        client.close()


def test_exports_preserve_shadow_policy_and_historical_provenance(controlled_client):
    client, results = controlled_client
    finding = results.findings[0]
    envelope = finding.unified_assessment
    text = client.get(f"/api/export/json?scan_id={SCAN_ID}").text
    csv_text = client.get(f"/api/export/csv?scan_id={SCAN_ID}").text
    report = client.get(f"/api/takedown/{DOMAIN}?scan_id={SCAN_ID}").json()["report"]
    assert envelope.policy_version in text
    assert envelope.policy_version in csv_text
    assert "SHADOW ASSESSMENT" in report
    assert envelope.calibration_status in report
    assert "obs-fixture-1" in csv_text
    # Legacy authoritative values are untouched by the additive shadow fields.
    assert finding.score == 5 and finding.tier is Tier.LOW


def test_provider_restricted_evidence_still_blocks_export(monkeypatch):
    finding = _finding()
    finding.facts = SimpleNamespace(
        source="restricted-provider",
        provider_id="restricted-provider",
        license_ref="RESEARCH_ONLY",
        data_use_restrictions=["NO_EXPORT"],
        a_records=[], aaaa_records=[], mx_records=[], ns_records=[],
        spf=None, dmarc=None, created_days_ago=None, registrar=None,
        asn=None, asn_org=None, country=None, region=None, netblock=None,
        infra_role=None, rdns=None, abuse_contact=None, past_ips=[],
        tls_issuer=None, tls_subject=None, tls_sans=[], tls_not_before=None,
        tls_not_after=None, tls_fingerprint=None, dns_status="unknown",
        observed_at=None, tls_observed_at=None, source_metadata={},
    )
    with pytest.raises(ProviderPolicyViolation):
        exporters.export_json([finding])
