"""CP9.1D evidence-aware scoring, confidence and explanation tests."""
from __future__ import annotations

import json

import pytest

from core.intelligence.assessment import (
    ASSESSMENT_VERSION,
    RiskCategory,
    assess_evidence,
    legacy_assessment,
)
from core.intelligence.evidence import (
    CollectionStatus,
    EvidenceType,
    SourceIndependence,
    VerificationDimension,
    correlate,
    make_observation,
)
from core.schemas import FindingSchema, ThreatAssessmentSchema
from core.verification import EvidencePolarity

DOMAIN = "acmecorp-login.example"
TIME = "2026-01-15T12:00:00+00:00"


def _obs(
    evidence_type=EvidenceType.DNS_A,
    dimension=VerificationDimension.DNS,
    provider="dns",
    upstream="System DNS",
    status=CollectionStatus.OBSERVED,
    polarity=EvidencePolarity.POSITIVE,
    value="203.0.113.10",
    observed_at=TIME,
    error_class=None,
    independence=SourceIndependence.UNKNOWN,
):
    observation = make_observation(
        domain=DOMAIN,
        evidence_type=evidence_type,
        dimension=dimension,
        provider_id=provider,
        upstream_source=upstream,
        observed_at=observed_at,
        collected_at=TIME,
        polarity=polarity,
        value=value,
        status=status,
        error_class=error_class,
        observation_identity=f"{evidence_type.value}-{value}-{observed_at}",
    )
    observation = correlate([observation]).observations[0]
    from dataclasses import replace
    return replace(observation, independence=independence).to_dict()


def _verify(**overrides):
    base = {
        "registration": "UNKNOWN", "dns": "UNKNOWN", "website": "NOT_CHECKED",
        "intelligence": "UNAVAILABLE", "observation": "GENERATED_ONLY",
        "reason": "No evidence", "polarity": "GENERATED_ONLY",
    }
    base.update(overrides)
    return base


def _assess(observations=(), verification=None, inspection=None, threat_intel=None,
            similarity_pct=95, candidate=None, correlation=None):
    return assess_evidence(
        verification=verification or _verify(),
        observations=list(observations),
        correlation=correlation,
        inspection=inspection,
        candidate=candidate or {"technique": "combosquatting", "registrable": DOMAIN},
        similarity_pct=similarity_pct,
        threat_intel=threat_intel,
    )


# --- 18 deterministic fixture conditions ------------------------------------

def test_high_similarity_without_evidence_is_undetermined() -> None:
    result = _assess(similarity_pct=99)
    assert result.threat_risk_tier == "UNDETERMINED"
    assert result.threat_risk_score == 0
    assert result.explanation.confidence_limitations
    assert "insufficient evidence" in result.explanation.summary.lower()


def test_registration_only_is_not_high_risk() -> None:
    observation = _obs(
        EvidenceType.RDAP_REGISTRATION, VerificationDimension.REGISTRATION,
        provider="rdap", upstream="registry", value="registrar",
    )
    result = _assess(
        [observation],
        _verify(registration="REGISTERED", dns="UNKNOWN", observation="CURRENT_OBSERVATION"),
        similarity_pct=99,
    )
    assert result.threat_risk_tier in {"WATCH", "LOW"}
    assert result.threat_risk_score <= 15
    assert not any(
        item.category in {RiskCategory.SUSPICIOUS_BEHAVIOR, RiskCategory.REPORTED_ABUSE}
        for item in result.contributions
    )


def test_dns_resolution_alone_is_not_high_risk() -> None:
    result = _assess(
        [_obs()], _verify(dns="RESOLVING", observation="CURRENT_OBSERVATION")
    )
    assert result.threat_risk_score <= 15
    assert result.threat_risk_tier in {"WATCH", "LOW"}


def test_benign_resolving_lookalike_stays_low() -> None:
    result = _assess(
        [_obs()], _verify(dns="RESOLVING", observation="CURRENT_OBSERVATION"),
        similarity_pct=60, candidate={"technique": "suffix_addition", "registrable": DOMAIN},
    )
    assert result.threat_risk_score < 20
    assert result.threat_risk_tier == "LOW"


def test_historical_ct_only_is_not_current_activity() -> None:
    certificate = _obs(EvidenceType.CERTIFICATE_OBSERVATION, VerificationDimension.CERTIFICATE,
                       provider="ct", upstream="crt.sh", value="historical.com")
    result = _assess(
        [certificate],
        _verify(observation="HISTORICAL_OBSERVATION", website="NOT_CHECKED"),
    )
    assert result.threat_risk_tier in {"WATCH", "LOW"}
    assert DOMAIN in result.explanation.historical_evidence or result.explanation.historical_evidence
    assert "current activity" in result.explanation.summary.lower() or result.threat_risk_score <= 15


def test_negative_only_evidence_cannot_create_positive_risk() -> None:
    negative = _obs(
        polarity=EvidencePolarity.NEGATIVE, status=CollectionStatus.NO_RECORD,
        value="nxdomain",
    )
    result = _assess([negative], _verify(dns="NON_RESOLVING", polarity="NEGATIVE",
                                          observation="CURRENT_OBSERVATION"))
    assert result.threat_risk_score == 0
    assert result.threat_risk_tier == "UNDETERMINED"


def test_provider_timeout_reduces_confidence_not_maliciousness() -> None:
    timeout = _obs(
        status=CollectionStatus.TIMEOUT, polarity=EvidencePolarity.INCONCLUSIVE,
        value=None, error_class="timeout",
    )
    result = _assess([timeout], _verify(observation="INCONCLUSIVE", polarity="INCONCLUSIVE"))
    assert result.threat_risk_score == 0
    assert any("provider" in item.lower() for item in result.explanation.confidence_limitations)


def test_conflicting_observations_reduce_confidence() -> None:
    positive = _obs(value="registered", observed_at=TIME)
    negative = _obs(value="not registered", polarity=EvidencePolarity.NEGATIVE,
                    observed_at=TIME, provider="rdap-b", upstream="registry-b")
    correlation = correlate([make_observation(
        domain=DOMAIN, evidence_type=EvidenceType.RDAP_REGISTRATION,
        dimension=VerificationDimension.REGISTRATION, provider_id="rdap-a",
        upstream_source="registry-a", observed_at=TIME, collected_at=TIME,
        polarity=EvidencePolarity.POSITIVE, value="registered",
    ), make_observation(
        domain=DOMAIN, evidence_type=EvidenceType.RDAP_REGISTRATION,
        dimension=VerificationDimension.REGISTRATION, provider_id="rdap-b",
        upstream_source="registry-b", observed_at=TIME, collected_at=TIME,
        polarity=EvidencePolarity.NEGATIVE, value="not registered",
    )]).to_dict()
    result = _assess(
        [positive, negative], _verify(observation="CURRENT_OBSERVATION"),
        correlation=correlation,
    )
    assert result.explanation.contradictions
    assert any("contradict" in item.lower() for item in result.limitations)


def test_duplicate_upstream_report_does_not_double_risk() -> None:
    report = _obs(EvidenceType.THREAT_REPORT, VerificationDimension.INTELLIGENCE,
                  provider="vt", upstream="shared-feed", value="abuse",
                  independence=SourceIndependence.SHARED_UPSTREAM)
    result = _assess(
        [report], _verify(intelligence="REPORTED_ABUSE", observation="CURRENT_OBSERVATION"),
        threat_intel={"malicious_votes": 3, "blocklists": ["list"]},
        correlation={"independence_counts": {"SHARED_UPSTREAM": 1}, "contradictions": []},
    )
    assert any(
        item.category is RiskCategory.REPORTED_ABUSE and item.points == 30
        for item in result.contributions
    )
    assert result.explanation.shared_upstream


def test_independent_observations_increase_confidence() -> None:
    dns = _obs()
    rdap = _obs(EvidenceType.RDAP_REGISTRATION, VerificationDimension.REGISTRATION,
                provider="rdap", upstream="registry", value="registrar")
    result = _assess(
        [dns, rdap], _verify(dns="RESOLVING", registration="REGISTERED",
                              observation="CURRENT_OBSERVATION"),
        correlation={"independence_counts": {"INDEPENDENT": 2}, "contradictions": []},
    )
    assert any("independent" in item for item in result.explanation.confidence_contributions)
    assert result.evidence_confidence_score >= 70


def test_stale_abuse_report_has_no_risk_points() -> None:
    report = _obs(EvidenceType.THREAT_REPORT, VerificationDimension.INTELLIGENCE,
                  provider="vt", upstream="feed", value="abuse",
                  error_class="stale report")
    result = _assess(
        [report], _verify(intelligence="REPORTED_ABUSE", observation="HISTORICAL_OBSERVATION"),
        threat_intel={"malicious_votes": 4, "blocklists": ["list"]},
    )
    assert not any(item.category is RiskCategory.REPORTED_ABUSE for item in result.contributions)
    assert any("stale" in item.lower() for item in result.limitations)


def test_suspicious_login_page_raises_behavior_risk() -> None:
    observation = _obs()
    inspection = {
        "title": "Sign in",
        "forms": [{"form_type": "login", "fields": [{"name": "pass", "type": "password"}]}],
        "redirects": [],
    }
    result = _assess(
        [observation], _verify(dns="RESOLVING", website="ACTIVE",
                                observation="CURRENT_OBSERVATION"),
        inspection=inspection,
    )
    assert any(item.category is RiskCategory.SUSPICIOUS_BEHAVIOR for item in result.contributions)
    assert result.threat_risk_tier in {"WATCH", "HIGH", "CRITICAL"}


def test_credential_collection_is_strong_behavior_evidence() -> None:
    inspection = {"forms": [{"form_type": "login", "fields": [{"type": "password"}]}]}
    result = _assess(
        [_obs()], _verify(dns="RESOLVING", website="ACTIVE", observation="CURRENT_OBSERVATION"),
        inspection=inspection,
    )
    assert any(item.points == 25 for item in result.contributions)


def test_legitimate_brand_domain_stays_low() -> None:
    result = _assess(
        [_obs()], _verify(dns="RESOLVING", observation="CURRENT_OBSERVATION"),
        similarity_pct=100, candidate={"technique": "unknown", "registrable": "acmecorp.com"},
    )
    assert result.threat_risk_tier in {"WATCH", "LOW"}


def test_mixed_signals_combine_without_double_counting() -> None:
    inspection = {"forms": [{"form_type": "login", "fields": [{"type": "password"}]}]}
    report = _obs(EvidenceType.THREAT_REPORT, VerificationDimension.INTELLIGENCE,
                  provider="vt", upstream="feed", value="abuse")
    result = _assess(
        [_obs(), report],
        _verify(dns="RESOLVING", website="ACTIVE", intelligence="REPORTED_ABUSE",
                 observation="CURRENT_OBSERVATION"),
        inspection=inspection,
        threat_intel={"malicious_votes": 4, "blocklists": ["list"]},
    )
    assert result.threat_risk_score >= 45
    assert result.threat_risk_tier in {"HIGH", "CRITICAL"}
    assert len({item.signal_key for item in result.contributions}) == len(result.contributions)


def test_legacy_finding_uses_explicit_legacy_assessment() -> None:
    result = legacy_assessment()
    assert result.assessment_version == "legacy"
    assert result.threat_risk_tier == "UNDETERMINED"
    assert result.explanation.confidence_limitations
    schema = FindingSchema(
        brand="acmecorp.com",
        candidate={"domain": DOMAIN, "ascii_form": DOMAIN, "registrable": DOMAIN,
                   "family": "test", "rule": "test", "technique": "test",
                   "importance": "Low", "weight": 10, "provenance": {}},
        facts=None, signals=[], tier="LOW", score=10, similarity_pct=90,
        mutation_type="Test", status="UNRESOLVED",
    )
    assert schema.threat_assessment.assessment_version == "legacy"


def test_incomplete_inspection_does_not_invent_behavior() -> None:
    result = _assess(
        [_obs()], _verify(dns="RESOLVING", website="UNKNOWN",
                          observation="CURRENT_OBSERVATION"),
        inspection={"errors": [{"kind": "timeout"}]},
    )
    assert not any(item.category is RiskCategory.SUSPICIOUS_BEHAVIOR for item in result.contributions)
    assert "website" in result.explanation.unknown_dimensions


def test_strong_evidence_with_low_completeness_has_low_confidence() -> None:
    inspection = {"forms": [{"form_type": "login", "fields": [{"type": "password"}]}]}
    result = _assess(
        [_obs()], _verify(dns="RESOLVING", website="ACTIVE",
                          observation="CURRENT_OBSERVATION"),
        inspection=inspection,
    )
    assert result.threat_risk_tier in {"WATCH", "HIGH", "CRITICAL"}
    assert result.evidence_confidence_score < 70
    assert "website" not in result.explanation.unknown_dimensions


# --- semantics, serialization and API ---------------------------------------

def test_weights_are_provisional_and_explanation_is_traceable() -> None:
    result = _assess([_obs()], _verify(dns="RESOLVING", observation="CURRENT_OBSERVATION"))
    assert result.assessment_version == ASSESSMENT_VERSION
    assert result.explanation.summary
    for contribution in result.contributions:
        assert contribution.reason and contribution.signal_key
    assert json.loads(json.dumps(result.to_dict()))["assessment_version"] == ASSESSMENT_VERSION


def test_schema_round_trip_preserves_assessment() -> None:
    result = _assess([_obs()], _verify(dns="RESOLVING", observation="CURRENT_OBSERVATION"))
    schema = ThreatAssessmentSchema.from_assessment(result)
    assert schema.model_dump(mode="json")["threat_risk_tier"] == result.threat_risk_tier


@pytest.mark.parametrize("observation_class", ["GENERATED_ONLY", "INCONCLUSIVE"])
def test_no_positive_evidence_never_produces_positive_risk(observation_class: str) -> None:
    result = _assess(verification=_verify(observation=observation_class,
                                            polarity="INCONCLUSIVE"))
    assert result.threat_risk_score == 0
    assert result.threat_risk_tier == "UNDETERMINED"
