"""DIE-10 shadow-mode integration tests.

Real app/service functions with controlled evidence only. No network, no
provider activation, no scoring promotion, no migration and no external AI
calls. Legacy externally visible fields are asserted unchanged.
"""
from __future__ import annotations

import asyncio
import json
from datetime import datetime, timezone
from types import SimpleNamespace
from uuid import uuid4

import pytest

import app as app_module
import core.schemas as schemas
import persistence.service as service
from core import ai_analyst, exporters
from core.intelligence.adapters import observations_from_url_evaluation
from core.schemas import (
    CandidateSchema,
    FindingSchema,
    InspectionResultSchema,
    Status,
    Tier,
    UrlInfrastructureSchema,
    UrlRegistrationSchema,
    UrlRiskEvaluation,
)
from persistence.config import PAYLOAD_VERSION

TENANT = "11111111-1111-1111-1111-111111111111"


def _finding(*, score: int = 5, tier: Tier = Tier.LOW) -> FindingSchema:
    return FindingSchema(
        brand="Example",
        candidate=CandidateSchema(
            domain="login.example-verify.test",
            ascii_form="login.example-verify.test",
            registrable="example-verify.test",
            family="typosquatting",
            rule="drop_char",
            technique="typo",
            importance="Medium",
            weight=10,
        ),
        facts=None,
        signals=[],
        tier=tier,
        score=score,
        similarity_pct=90,
        mutation_type="Character omission",
        status=Status.FIXTURE,
    )


def _observation(observation_id: str, **overrides):
    record = {
        "observation_id": observation_id,
        "domain": "example-verify.test",
        "entity_scope": "DOMAIN",
        "tenant_id": TENANT,
        "observation_freshness": "CURRENT",
        "collection_outcome": "SUCCESS_WITH_VALUE",
        "status": "OBSERVED",
        "provenance": "OBSERVED",
        "upstream_source": "controlled-reputation-fixture",
        "signal": "INDEPENDENT_ABUSE",
        "evidence_type": "THREAT_REPORT",
        "polarity": "POSITIVE",
        "malicious_votes": 5,
        "blocklists": ["controlled-list"],
    }
    record.update(overrides)
    return record


def _obs_schema(record):
    """Minimal observation DTO double with a correctly captured payload."""
    return SimpleNamespace(model_dump=lambda mode="json", value=record: value)


def _controlled_observations():
    return [
        _observation("obs-abuse-1"),
        _observation(
            "obs-fixture-1",
            provenance="FIXTURE",
            upstream_source="controlled-generated-fixture",
        ),
        _observation(
            "obs-timeout-1",
            status="TIMEOUT",
            collection_outcome="FAILED",
        ),
    ]


def test_additive_default_is_fail_closed_and_legacy_fields_unmodified():
    finding = _finding(score=71, tier=Tier.HIGH)
    envelope = finding.unified_assessment
    assert envelope.status == "UNAVAILABLE"
    assert envelope.enforcement == "SHADOW_EXPERIMENTAL"
    assert envelope.calibration_status == "BLOCKED"
    assert envelope.threat_assessment is None
    assert finding.score == 71
    assert finding.tier is Tier.HIGH

    payload = finding.model_dump(mode="json")
    assert payload["score"] == 71
    assert payload["tier"] == "HIGH"
    assert payload["unified_assessment"]["enforcement"] == "SHADOW_EXPERIMENTAL"

    # A historical payload without the additive field still deserializes.
    legacy = dict(payload)
    legacy.pop("unified_assessment")
    restored = FindingSchema.model_validate(legacy)
    assert restored.unified_assessment.status == "UNAVAILABLE"
    assert restored.score == 71


def test_shadow_wiring_records_reasons_and_is_deterministic():
    # Legacy CRITICAL without independent abuse: an evidenced integrity defect
    # (E1) that must be recorded as a disagreement, not silently corrected.
    finding = _finding(score=80, tier=Tier.CRITICAL)
    before = (finding.score, finding.tier)

    envelope = app_module._shadow_assessment_for(
        finding,
        observations=[
            _obs_schema(record)
            for record in _controlled_observations()
        ],
        organization_id=TENANT,
        investigation_id="22222222-2222-2222-2222-222222222222",
    )
    assert envelope.status == "AVAILABLE", envelope.reason
    assert envelope.enforcement == "SHADOW_EXPERIMENTAL"
    assert envelope.calibration_status == "UNCALIBRATED_POLICY"
    assert envelope.policy_version.startswith("die10-")
    assert "obs-fixture-1" in envelope.excluded_evidence
    assert envelope.rule_ids, "engine must surface qualitative rule ids"
    assert envelope.disagreements, "material shadow/legacy disagreements must be recorded"
    assert all(
        "experimental" in item["reason"] or "shadow" in item["reason"]
        for item in envelope.disagreements
    )

    # No silent promotion: nothing touched legacy externally visible fields.
    assert (finding.score, finding.tier) == before
    assert finding.primary_threat_tier == ""
    assert finding.assessment_basis == "legacy"

    replay = app_module._shadow_assessment_for(
        finding,
        observations=[
            _obs_schema(record)
            for record in _controlled_observations()
        ],
        organization_id=TENANT,
        investigation_id="22222222-2222-2222-2222-222222222222",
    )
    assert json.loads(envelope.model_dump_json()) == json.loads(replay.model_dump_json())


def test_engine_absence_fails_closed(monkeypatch):
    monkeypatch.setattr(schemas, "_load_unified_engine", lambda: None)
    envelope = schemas.build_unified_assessment(observations=_controlled_observations())
    assert envelope.status == "UNAVAILABLE"
    assert envelope.reason == "unified_assessment_engine_unavailable"
    assert envelope.policy_version == "unavailable"
    assert envelope.threat_assessment is None
    assert envelope.excluded_evidence == []


def test_exports_preserve_policy_calibration_exclusions_and_restrictions():
    finding = _finding()
    finding.unified_assessment = app_module._shadow_assessment_for(
        finding,
        observations=[
            _obs_schema(record)
            for record in _controlled_observations()
        ],
        organization_id=TENANT,
    )
    envelope = finding.unified_assessment
    csv_text = exporters.export_csv([finding])
    json_text = exporters.export_json([finding])
    report = exporters.generate_takedown_report(finding)
    misp = exporters.generate_misp_event(finding)
    tags = [tag["name"] for tag in misp["Event"]["Tag"]]

    assert "unified_policy_version" in csv_text
    assert envelope.policy_version in csv_text
    assert "obs-fixture-1" in csv_text
    assert json.loads(json_text)["findings"][0]["unified_assessment"]["status"] == "AVAILABLE"
    assert "SHADOW ASSESSMENT" in report
    assert envelope.policy_version in report
    assert envelope.calibration_status in report
    assert any(tag.startswith("unified-policy:" + envelope.policy_version) for tag in tags)
    assert any("unified-calibration:" in tag for tag in tags)
    assert finding.score == 5 and finding.tier is Tier.LOW


def test_ai_context_accepts_only_server_generated_assessment(monkeypatch):
    forged = {
        "status": "AVAILABLE",
        "policy_version": "FORGED_POLICY",
        "calibration_status": "CALIBRATED",
        "threat_assessment": "CONFIRMED_THREAT",
        "enforcement": "PRODUCTION",
    }
    server = {
        "status": "AVAILABLE",
        "reason": "",
        "enforcement": "SHADOW_EXPERIMENTAL",
        "policy_version": "die10-unified-assessment-policy-v1",
        "calibration_status": "UNCALIBRATED_POLICY",
        "threat_assessment": "INSUFFICIENT_EVIDENCE",
        "excluded_evidence": ["obs-fixture-1"],
        "restrictions": ["NO_DERIVED_USE"],
        "disagreements": [{"kind": "threat_concern_mismatch"}],
    }
    raw = _finding().model_dump(mode="json")
    raw["unified_assessment"] = forged

    assert ai_analyst._safe_finding_snapshot("login.example-verify.test", raw)["unified_assessment"] is None
    snapshot = ai_analyst._safe_finding_snapshot(
        "login.example-verify.test", raw, unified_assessment=server
    )["unified_assessment"]
    assert snapshot["policy_version"] == server["policy_version"]
    assert snapshot["calibration_status"] == "UNCALIBRATED_POLICY"
    assert snapshot["excluded_evidence"] == ["obs-fixture-1"]
    assert snapshot["disagreement_kinds"] == ["threat_concern_mismatch"]
    assert "FORGED" not in json.dumps(snapshot)

    captured = {}

    async def fake_generate(system, prompt, *, json_mode, ledger=None):
        captured["prompt"] = prompt
        return (
            json.dumps({
                "in_scope": True,
                "answer": "grounded",
                "executive_summary": "",
                "key_risk_drivers": [],
                "infrastructure_and_registration_notes": [],
                "recommended_next_steps": [],
            }),
            "controlled-model",
            "Controlled Model",
        )

    monkeypatch.setattr(ai_analyst, "_generate", fake_generate)
    asyncio.run(
        ai_analyst.explain_domain(
            client_key="die10-test",
            domain="login.example-verify.test",
            finding=raw,
            question=None,
            history=[],
            unified_assessment=server,
        )
    )
    assert "FORGED" not in captured["prompt"]
    assert server["policy_version"] in captured["prompt"]


@pytest.mark.asyncio
async def test_app_strips_caller_assessment_and_uses_persisted_envelope(monkeypatch):
    from core.ratelimit import RateLimitDecision

    async def allow(db, key):
        return RateLimitDecision(True, 11, 0)

    monkeypatch.setattr(app_module.AI_EXPLAIN_LIMITER, "check", allow)

    forged = {"status": "AVAILABLE", "policy_version": "FORGED", "enforcement": "PRODUCTION"}
    server = {
        "status": "AVAILABLE",
        "policy_version": "die10-unified-assessment-policy-v1",
        "calibration_status": "UNCALIBRATED_POLICY",
        "enforcement": "SHADOW_EXPERIMENTAL",
    }
    persisted = SimpleNamespace(
        candidate=SimpleNamespace(domain="login.example-verify.test", ascii_form="login.example-verify.test"),
        status=SimpleNamespace(value="FIXTURE"),
        unified_assessment=SimpleNamespace(model_dump=lambda mode="json": server),
        model_dump=lambda mode="json": {
            "brand": "Example", "score": 5, "status": "FIXTURE",
            "facts": {"source": "OFFLINE FIXTURE"}, "inspection": None,
            "signals": [], "unified_assessment": forged,
        },
    )

    async def fake_lookup(*, db, auth, scan_id):
        return SimpleNamespace(
            scan=SimpleNamespace(
                id=scan_id, status="completed", online_enrich=False, inspect_websites=False
            )
        )

    async def fake_results(db, scan):
        return SimpleNamespace(findings=[persisted])

    monkeypatch.setattr(app_module, "load_authorized_scan", fake_lookup)
    monkeypatch.setattr(app_module.persistence_service, "load_results", fake_results)

    captured = {}

    async def fake_explain(**kwargs):
        captured.update(kwargs)
        return {"in_scope": True, "answer": "ok"}

    monkeypatch.setattr(app_module, "explain_domain", fake_explain)

    class Ledger:
        tenant = SimpleNamespace(auth=object(), db=object())
        organization_id = "org-1"

    req = schemas.AiExplainRequest(
        domain="login.example-verify.test",
        finding={
            "domain": "login.example-verify.test", "brand": "Example",
            "score": 99, "status": "LIVE",
            "unified_assessment": forged,
        },
        scan_id=uuid4(),
    )
    await app_module.ai_explain_domain(
        req,
        SimpleNamespace(client=SimpleNamespace(host="die10")),
        None,
        Ledger(),
    )
    assert captured["unified_assessment"] == server
    assert captured["finding"]["unified_assessment"] == forged  # sanitizer ignores it
    assert captured["finding"]["score"] == 5  # persisted value replaced caller value


def test_persistence_projection_is_read_only_and_replay_verified():
    finding = _finding()
    finding.unified_assessment = app_module._shadow_assessment_for(
        finding,
        observations=[
            _obs_schema(record)
            for record in _controlled_observations()
        ],
        organization_id=TENANT,
    )
    payload = finding.model_dump(mode="json")

    projected = service.project_unified_assessment(payload)
    assert projected.status == "AVAILABLE"
    assert projected.policy_version == finding.unified_assessment.policy_version
    assert projected.excluded_evidence == finding.unified_assessment.excluded_evidence

    # Frozen replay: projection does not mutate or recompute the stored payload.
    snapshot = json.dumps(payload, sort_keys=True)
    service.project_unified_assessment(payload)
    assert json.dumps(payload, sort_keys=True) == snapshot

    legacy_payload = dict(payload)
    legacy_payload.pop("unified_assessment")
    assert service.project_unified_assessment(legacy_payload).status == "UNAVAILABLE"
    assert service.project_unified_assessment({"unified_assessment": "not-an-object"}).status == "UNAVAILABLE"
    promoted = dict(payload)
    promoted["unified_assessment"] = dict(payload["unified_assessment"], enforcement="PRODUCTION")
    assert service.project_unified_assessment(promoted).status == "UNAVAILABLE"


def _url_evaluation() -> UrlRiskEvaluation:
    inspection = InspectionResultSchema(
        domain="login.example-verify.test",
        url="https://login.example-verify.test/",
        final_url="https://login.example-verify.test/",
        title="Sign in",
        forms=[],
        redirects=[],
        screenshots={},
        errors=[],
        timestamp=datetime.now(timezone.utc),
        inspection_duration_ms=0,
    )
    return UrlRiskEvaluation(
        url="https://login.example-verify.test/",
        final_url="https://login.example-verify.test/",
        hostname="login.example-verify.test",
        registrable="example-verify.test",
        reference_brand=None,
        risk_score=18,
        severity=Tier.WATCH,
        confidence_score=10,
        confidence_level="LOW",
        similarity_pct=None,
        registration=UrlRegistrationSchema(registrar="Controlled Registrar"),
        infrastructure=UrlInfrastructureSchema(asn=None),
        inspection=inspection,
        business_impact={"impact_level": "LOW"},
        evaluated_at=datetime.now(timezone.utc),
    )


def test_url_inspection_shadow_uses_captured_evidence_once(monkeypatch):
    evaluation = _url_evaluation()
    records = observations_from_url_evaluation(evaluation, tenant_id=TENANT)
    calls = {"count": 0}
    real_adapter = observations_from_url_evaluation

    def counted(*args, **kwargs):
        calls["count"] += 1
        return real_adapter(*args, **kwargs)

    monkeypatch.setattr(app_module, "observations_from_url_evaluation", counted)

    envelope = app_module._shadow_assessment_for_url(
        evaluation, records, organization_id=TENANT
    )
    evaluation.unified_assessment = envelope
    assert calls["count"] == 0, "shadow wiring must not collect evidence again"
    assert envelope.status == "AVAILABLE", envelope.reason
    assert envelope.enforcement == "SHADOW_EXPERIMENTAL"
    assert envelope.policy_version.startswith("die10-")
    assert "unified_assessment" in evaluation.model_dump(mode="json")
    assert evaluation.risk_score == 18 and evaluation.severity is Tier.WATCH

    # Read-side URL projection never re-evaluates or rewrites history.
    fake_row = SimpleNamespace(
        status="completed",
        payload_version=PAYLOAD_VERSION,
        result=evaluation.model_dump(mode="json"),
    )
    record = service.url_inspection_record(fake_row)
    assert record.evaluation.unified_assessment.status == "AVAILABLE"
    assert record.evaluation.risk_score == 18


def test_scan_summary_rollup_is_not_a_promotion_signal():
    assert schemas.scan_summary_unified_assessment([_finding()]).status == "UNAVAILABLE"
    finding = _finding()
    finding.unified_assessment = schemas.UnifiedAssessmentEnvelope.from_assessment(
        SimpleNamespace(
            policy_version="die10-unified-assessment-policy-v1",
            calibration_status="UNCALIBRATED_POLICY",
            threat_assessment="SUSPICIOUS",
            investigation_priority="ROUTINE",
            excluded_evidence=("obs-fixture-1",),
        ),
        context={"data_use_restrictions": ["NO_DERIVED_USE"]},
    )
    summary = schemas.scan_summary_unified_assessment([finding])
    assert summary.status == "AVAILABLE"
    assert summary.enforcement == "SHADOW_EXPERIMENTAL"
    assert summary.policy_version == finding.unified_assessment.policy_version
    assert summary.restrictions == ["NO_DERIVED_USE"]
    assert summary.threat_assessment is None
