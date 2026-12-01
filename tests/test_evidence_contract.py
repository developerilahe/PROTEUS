"""DIE-03 §44 evidence-contract invariants (semantic, not serialization-only).

These tests exercise the contract helpers directly. No network, no provider
activation, no persistence and no scoring changes are involved.
"""
from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timedelta, timezone

import pytest

from core.enrichment.models import LookupResult, LookupStatus
from core.intelligence.assessment import assess_evidence
from core.intelligence.conflicts import (
    ConflictResolution,
    analyze_conflicts,
)
from core.intelligence.evidence import (
    DERIVATION_TRANSFORMS,
    correlate,
    CollectionOutcome,
    CollectionStatus,
    ContradictionKind,
    EntityScope,
    EvidenceType,
    FailureReason,
    NegativeKind,
    ObservationFreshness,
    ObservationPolarity,
    Provenance,
    SourceIndependence,
    VerificationDimension,
    make_observation,
)
from core.intelligence.freshness import (
    FreshnessReason,
    FreshnessState,
    ValidityKind,
    current_observation_ids,
    evaluate_freshness,
    grants_current_observation_credit,
    set_clock,
)
from core.intelligence.provenance import (
    are_independent,
    authoritative_negative,
    content_fingerprint,
    entity_identity,
    evidence_identity,
    lineage,
    make_derived_observation,
    map_failure,
    map_inspection_item,
    map_lookup_result,
    policy_decision_for_destination,
    reason_from_http_status,
    same_scope,
    scope_matches,
    usable_evidence,
)
from core.verification import EvidencePolarity

NOW_DT = datetime(2026, 6, 1, tzinfo=timezone.utc)
NOW = NOW_DT.isoformat()
OLD = (NOW_DT - timedelta(days=137)).isoformat()
CT_OLD = (NOW_DT - timedelta(days=400)).isoformat()
EXPIRED = "2026-01-16T00:00:00+00:00"
RECENT = "2026-05-31T23:00:00+00:00"


def _obs(**kwargs):
    defaults = dict(
        domain="acmecorp.example",
        evidence_type=EvidenceType.DNS_A,
        dimension=VerificationDimension.DNS,
        provider_id="dns",
        upstream_source="System DNS",
        observed_at=NOW,
        collected_at=NOW,
        expires_at=None,
        polarity=EvidencePolarity.POSITIVE,
        value="203.0.113.10",
        status=CollectionStatus.OBSERVED,
        freshness="CURRENT",
        collection_outcome=CollectionOutcome.SUCCESS_WITH_VALUE,
        evidence_polarity=ObservationPolarity.POSITIVE,
        observation_freshness=ObservationFreshness.CURRENT,
        provenance=Provenance.DIRECT_OBSERVATION,
        tenant_id="tenant-a",
        current_observation_credit=True,
    )
    defaults.update(kwargs)
    return make_observation(**defaults)


# 1. Generated-only ----------------------------------------------------------
def test_generated_only_is_not_an_observation() -> None:
    generated = _obs(
        provider_id="generator", upstream_source="generation",
        observed_at=None, value=None, polarity=EvidencePolarity.GENERATED_ONLY,
        status=CollectionStatus.NOT_COLLECTED, freshness="NOT_APPLICABLE",
        collection_outcome=CollectionOutcome.NOT_ATTEMPTED,
        evidence_polarity=ObservationPolarity.NOT_APPLICABLE,
        observation_freshness=ObservationFreshness.NOT_APPLICABLE,
        provenance=Provenance.GENERATED_HYPOTHESIS,
        current_observation_credit=False,
    )
    assert generated.evidence_polarity is ObservationPolarity.NOT_APPLICABLE
    assert generated.provenance is Provenance.GENERATED_HYPOTHESIS
    assert generated.value is None
    assert not usable_evidence(generated)
    assert not authoritative_negative(generated)
    assert not grants_current_observation_credit(generated)
    assessment = assess_evidence(
        verification={"observation": "GENERATED_ONLY"},
        observations=[generated.to_dict()], correlation=None,
        inspection=None, candidate={}, similarity_pct=100,
    )
    assert assessment.threat_risk_score == 0
    assert assessment.contributions == ()
    assert assessment.threat_risk_tier == "UNDETERMINED"


# 2. Failure is never negative, safe or valuable -----------------------------
@pytest.mark.parametrize("reason", [
    FailureReason.TIMEOUT, FailureReason.SERVFAIL, FailureReason.REFUSED,
    FailureReason.HTTP_401, FailureReason.HTTP_403, FailureReason.HTTP_429,
    FailureReason.HTTP_5XX, FailureReason.MALFORMED,
    FailureReason.UNSUPPORTED_TLD, FailureReason.MISSING_KEY,
    FailureReason.DISABLED_PROVIDER, FailureReason.BUDGET_EXHAUSTED,
    FailureReason.POLICY_BLOCK, FailureReason.CANCELLED,
])
def test_failure_is_not_negative_safe_or_risky(reason: FailureReason) -> None:
    outcome = map_failure(reason)
    assert outcome.is_failure
    assert outcome.negative_kind is None
    assert outcome.evidence_polarity is ObservationPolarity.INCONCLUSIVE
    assert outcome.value_allowed is False
    assert outcome.safe_verdict is False
    assert outcome.risk_contribution is False
    observation = _obs(
        polarity=EvidencePolarity.INCONCLUSIVE, value=None,
        status=CollectionStatus.ERROR, freshness="UNKNOWN",
        collection_outcome=outcome.collection_outcome,
        evidence_polarity=outcome.evidence_polarity,
        observation_freshness=ObservationFreshness.NOT_APPLICABLE,
        negative_kind=None, reason_code=outcome.reason_code,
        current_observation_credit=False,
    )
    assert observation.value is None
    assert not usable_evidence(observation)
    assert not authoritative_negative(observation)
    assert not grants_current_observation_credit(observation)
    assessment = assess_evidence(
        verification={"observation": "INCONCLUSIVE"},
        observations=[observation.to_dict()], correlation=None,
        inspection=None, candidate={}, similarity_pct=100,
    )
    assert assessment.threat_risk_score == 0
    assert assessment.contributions == ()
    assert assessment.threat_risk_tier == "UNDETERMINED"


# 3. Authoritative negatives are distinct and scoped -------------------------
def test_authoritative_negatives_are_distinct_and_scoped() -> None:
    nxdomain = _obs(
        polarity=EvidencePolarity.NEGATIVE, value=None, status=CollectionStatus.NO_RECORD,
        negative_kind=NegativeKind.NXDOMAIN,
        collection_outcome=CollectionOutcome.SUCCESS_WITHOUT_VALUE,
        evidence_polarity=ObservationPolarity.NEGATIVE,
        current_observation_credit=False,
    )
    nodata = _obs(
        evidence_type=EvidenceType.DNS_MX,
        polarity=EvidencePolarity.NEGATIVE, value=None, status=CollectionStatus.NO_RECORD,
        negative_kind=NegativeKind.NODATA,
        collection_outcome=CollectionOutcome.SUCCESS_WITHOUT_VALUE,
        evidence_polarity=ObservationPolarity.NEGATIVE,
        current_observation_credit=False,
    )
    registry = _obs(
        evidence_type=EvidenceType.RDAP_REGISTRATION,
        dimension=VerificationDimension.REGISTRATION,
        entity_scope=EntityScope.REGISTRABLE_DOMAIN, scope_key="acmecorp.example",
        polarity=EvidencePolarity.NEGATIVE, value=None, status=CollectionStatus.NO_RECORD,
        negative_kind=NegativeKind.REGISTRY_NO_RECORD,
        collection_outcome=CollectionOutcome.SUCCESS_WITHOUT_VALUE,
        evidence_polarity=ObservationPolarity.NEGATIVE,
        current_observation_credit=False,
    )
    reputation = _obs(
        evidence_type=EvidenceType.THREAT_REPORT,
        dimension=VerificationDimension.INTELLIGENCE,
        provider_id="vt", upstream_source="VirusTotal",
        polarity=EvidencePolarity.NEGATIVE, value=None, status=CollectionStatus.NO_RECORD,
        negative_kind=NegativeKind.REPUTATION_NO_MATCH,
        collection_outcome=CollectionOutcome.SUCCESS_WITHOUT_VALUE,
        evidence_polarity=ObservationPolarity.NEGATIVE,
        current_observation_credit=False,
    )
    assert {nxdomain.negative_kind, nodata.negative_kind,
            registry.negative_kind, reputation.negative_kind} == {
        NegativeKind.NXDOMAIN, NegativeKind.NODATA,
        NegativeKind.REGISTRY_NO_RECORD, NegativeKind.REPUTATION_NO_MATCH,
    }
    assert all(authoritative_negative(item) for item in
               (nxdomain, nodata, registry, reputation))
    assert not any(grants_current_observation_credit(item) for item in
                   (nxdomain, nodata, registry, reputation))
    assert map_lookup_result(
        LookupResult(LookupStatus.NO_RECORDS, source="System DNS",
                     checked_at=NOW, detail="NXDOMAIN"),
        evidence_type=EvidenceType.DNS_A,
    ).negative_kind is NegativeKind.NXDOMAIN
    assert map_lookup_result(
        LookupResult(LookupStatus.NO_RECORDS, source="System DNS", checked_at=NOW),
        evidence_type=EvidenceType.DNS_MX,
    ).negative_kind is NegativeKind.NODATA
    assert map_lookup_result(
        LookupResult(LookupStatus.NO_RECORDS, source="rdap.org", checked_at=NOW),
        evidence_type=EvidenceType.RDAP_REGISTRATION,
    ).negative_kind is NegativeKind.REGISTRY_NO_RECORD
    no_match = map_lookup_result(
        LookupResult(LookupStatus.NO_RECORDS, source="VirusTotal", checked_at=NOW),
        evidence_type=EvidenceType.THREAT_REPORT,
    )
    assert no_match.negative_kind is NegativeKind.REPUTATION_NO_MATCH
    assert no_match.safe_verdict is False
    assert scope_matches(
        nxdomain, scope=EntityScope.DOMAIN, key="acmecorp.example", tenant_id="tenant-a"
    )
    assert not scope_matches(
        nxdomain, scope=EntityScope.REGISTRABLE_DOMAIN,
        key="acmecorp.example", tenant_id="tenant-a"
    )
    assessment = assess_evidence(
        verification={"observation": "CURRENT_OBSERVATION"},
        observations=[nxdomain.to_dict(), registry.to_dict()],
        correlation=None, inspection=None, candidate={}, similarity_pct=100,
    )
    assert assessment.threat_risk_tier == "UNDETERMINED"
    assert assessment.contributions == ()


# 4. Historical CT (DIE-GAP-217) --------------------------------------------
def test_400_day_old_ct_never_gets_current_observation_credit() -> None:
    decision = evaluate_freshness(
        evidence_type=EvidenceType.CERTIFICATE_OBSERVATION,
        observed_at=CT_OLD, collected_at=NOW, expires_at=None,
        ttl_seconds=None, now=NOW,
    )
    assert decision.state is FreshnessState.HISTORICAL
    assert decision.reason is FreshnessReason.HISTORICAL_CERTIFICATE
    assert decision.credit_current is False
    assert decision.age_seconds == 400 * 86_400
    historical_ct = _obs(
        evidence_type=EvidenceType.CERTIFICATE_OBSERVATION,
        dimension=VerificationDimension.CERTIFICATE,
        provider_id="crt.sh", upstream_source="crt.sh",
        observed_at=CT_OLD, collected_at=NOW,
        polarity=EvidencePolarity.POSITIVE, value="historical certificate",
        provenance=Provenance.PROVIDER_REPORTED,
        freshness="HISTORICAL",
        observation_freshness=ObservationFreshness.HISTORICAL,
        current_observation_credit=False,
    )
    assert historical_ct.current_observation_credit is False
    assert not grants_current_observation_credit(historical_ct)
    assert current_observation_ids([historical_ct]) == ()
    fresh = _obs()
    assert current_observation_ids([historical_ct, fresh]) == (fresh.observation_id,)
    assert evaluate_freshness(
        evidence_type=EvidenceType.DNS_A, observed_at=NOW, now=NOW
    ).credit_current is True


# 5. Synthetic display -------------------------------------------------------
def test_synthetic_display_is_not_evidence_or_corroboration() -> None:
    synthetic = _obs(
        provider_id="ui", upstream_source="display-layer",
        provenance=Provenance.SYNTHETIC_DISPLAY,
        polarity=EvidencePolarity.INCONCLUSIVE, value="UI placeholder",
        evidence_polarity=ObservationPolarity.NOT_APPLICABLE,
        observation_freshness=ObservationFreshness.NOT_APPLICABLE,
        freshness="NOT_APPLICABLE", current_observation_credit=False,
    )
    assert synthetic.provenance is not Provenance.DIRECT_OBSERVATION
    assert synthetic.provider_record_id is None
    assert not usable_evidence(synthetic)
    assert not authoritative_negative(synthetic)
    assert not grants_current_observation_credit(synthetic)
    assert not are_independent(synthetic, _obs())
    assert not any(
        item.independence is SourceIndependence.INDEPENDENT
        for item in correlate([synthetic, _obs()]).observations
    )


# 6. Derived lineage ---------------------------------------------------------
def test_derived_values_keep_full_lineage() -> None:
    source = _obs(provider_record_id="rdap-record-1")
    derived = make_derived_observation(
        sources=[source], transform_id="DOMAIN_AGE",
        transformation_version="2", derived_at=NOW,
        input_scope=["RDAP_REGISTRATION:acmecorp.example"],
        value="120 days",
        polarity=ObservationPolarity.INCONCLUSIVE,
    )
    record = lineage(derived)
    assert record.is_complete
    assert derived.provenance is Provenance.DERIVED
    assert derived.derived_from == (source.observation_id,)
    assert derived.transform_id == "domain-age"
    assert derived.transformation_version == "2"
    assert derived.derived_at == NOW
    assert derived.input_scope == ("RDAP_REGISTRATION:acmecorp.example",)
    assert derived.current_observation_credit is False
    assert evidence_identity(derived).derived_id == derived.observation_id
    assert evidence_identity(derived).derived_id != evidence_identity(source).evidence_id
    assert not are_independent(derived, source)
    for transform in DERIVATION_TRANSFORMS:
        value = make_derived_observation(
            sources=[source], transform_id=transform,
            transformation_version="1", derived_at=NOW,
            input_scope=[f"scope:{transform}"], value="derived",
        )
        assert lineage(value).is_complete
        assert value.transform_id == DERIVATION_TRANSFORMS[transform]
    with pytest.raises(ValueError):
        make_derived_observation(
            sources=[], transform_id="SIMILARITY", transformation_version="1",
            derived_at=NOW, input_scope=["x"], value="x",
        )


# 7. Duplicate replay --------------------------------------------------------
def test_duplicate_replay_does_not_manufacture_corroboration() -> None:
    first = _obs(provider_record_id="record-1", request_id="request-1")
    replay = replace(first)
    result = correlate([first, replay])
    assert result.duplicates_collapsed == 1
    assert len(result.observations) == 1
    assert not any(
        item.independence is SourceIndependence.INDEPENDENT
        for item in result.observations
    )
    later = _obs(
        observed_at="2026-06-02T00:00:00+00:00",
        collected_at="2026-06-02T00:00:00+00:00",
        provider_record_id="record-2", request_id="request-2",
    )
    separate = correlate([first, later])
    assert separate.duplicates_collapsed == 0
    assert len(separate.observations) == 2
    assert {item.observation_id for item in separate.observations} == {
        first.observation_id, later.observation_id,
    }
    assert not are_independent(first, later)
    assert not any(
        item.independence is SourceIndependence.INDEPENDENT
        for item in separate.observations
    )
    vt = _obs(provider_id="vt", upstream_source="shared-feed", value="abuse")
    urlhaus = _obs(provider_id="urlhaus", upstream_source="shared-feed", value="abuse")
    assert vt.provider_id != urlhaus.provider_id
    assert not are_independent(vt, urlhaus)


# 8. URL scope ---------------------------------------------------------------
def test_url_scope_is_not_domain_wide() -> None:
    url_observation = _obs(
        entity_scope=EntityScope.URL,
        scope_key="https://acmecorp.example/login",
        value="password field",
    )
    domain_observation = _obs()
    assert scope_matches(
        url_observation, scope=EntityScope.URL,
        key="https://acmecorp.example/login", tenant_id="tenant-a",
    )
    assert not scope_matches(
        url_observation, scope=EntityScope.DOMAIN,
        key="acmecorp.example", tenant_id="tenant-a",
    )
    assert not scope_matches(
        url_observation, scope=EntityScope.URL,
        key="https://acmecorp.example/other", tenant_id="tenant-a",
    )
    assert not are_independent(url_observation, domain_observation)
    analysis = analyze_conflicts([url_observation, domain_observation])
    assert analysis.contradictions == ()
    assert analysis.non_comparable_pairs == 1


# 9. Unknown timestamps ------------------------------------------------------
def test_unknown_timestamps_are_not_current_or_historical() -> None:
    missing = evaluate_freshness(observed_at=None, now=NOW)
    malformed = evaluate_freshness(observed_at="not-a-timestamp", now=NOW)
    assert missing.state is FreshnessState.UNKNOWN
    assert missing.reason is FreshnessReason.UNKNOWN_TIMESTAMP
    assert missing.credit_current is False
    assert malformed.state is FreshnessState.UNKNOWN
    assert malformed.credit_current is False
    unknown = _obs(observed_at=None, freshness="UNKNOWN",
                   observation_freshness=ObservationFreshness.UNKNOWN,
                   current_observation_credit=False)
    assert not grants_current_observation_credit(unknown)
    assert current_observation_ids([unknown]) == ()
    assert missing.observation_freshness is ObservationFreshness.UNKNOWN


# 10. Cache age and distinct expiry reasons ---------------------------------
def test_cache_hit_preserves_age_and_expiry_reasons_are_distinct() -> None:
    decision = evaluate_freshness(
        evidence_type=EvidenceType.DNS_A, observed_at=OLD, collected_at=NOW,
        from_cache=True, now=NOW,
    )
    assert decision.state is FreshnessState.STALE
    assert decision.cache_hit is True
    assert decision.observed_at == OLD
    assert decision.collected_at == NOW
    assert decision.age_seconds > 300
    assert "cache hit" in (decision.note or "").lower()
    uncached = evaluate_freshness(
        evidence_type=EvidenceType.DNS_A, observed_at=OLD, collected_at=NOW, now=NOW,
    )
    assert uncached.state is decision.state
    assert uncached.age_seconds == decision.age_seconds
    cache_expiry = evaluate_freshness(
        observed_at=OLD, collected_at=NOW, expires_at=EXPIRED,
        from_cache=True, now=NOW,
    )
    assert cache_expiry.reason is FreshnessReason.CACHE_EXPIRY
    assert cache_expiry.validity_kind is ValidityKind.CACHE_ENTRY
    assert evaluate_freshness(
        evidence_type=EvidenceType.CERTIFICATE_OBSERVATION,
        observed_at=OLD, expires_at=EXPIRED, now=NOW,
    ).reason is FreshnessReason.EXPIRED_CERTIFICATE
    assert evaluate_freshness(
        evidence_type=EvidenceType.RDAP_REGISTRATION,
        observed_at=OLD, expires_at=EXPIRED, now=NOW,
    ).reason is FreshnessReason.EXPIRED_REGISTRATION
    assert evaluate_freshness(
        evidence_type=EvidenceType.OWNERSHIP_VERIFICATION,
        observed_at=OLD, expires_at=EXPIRED, now=NOW,
    ).reason is FreshnessReason.EXPIRED_OWNERSHIP_VERIFICATION
    try:
        set_clock(lambda: NOW_DT)
        assert evaluate_freshness(observed_at=OLD, ttl_seconds=300).state is FreshnessState.STALE
        assert evaluate_freshness(observed_at=NOW, ttl_seconds=300).state is FreshnessState.CURRENT
    finally:
        set_clock(None)


# 11. Authorization failures -------------------------------------------------
@pytest.mark.parametrize("status,code", [(401, "HTTP_401"), (403, "HTTP_403")])
def test_authorization_failure_is_policy_blocked(status: int, code: str) -> None:
    outcome = map_lookup_result(
        LookupResult(LookupStatus.LOOKUP_FAILED, source="rdap.org",
                     checked_at=NOW, detail="unauthorized", http_status=status),
        evidence_type=EvidenceType.RDAP_REGISTRATION,
    )
    assert outcome.collection_outcome is CollectionOutcome.POLICY_BLOCKED
    assert outcome.reason_code == code
    assert reason_from_http_status(status) is FailureReason(code)
    assert outcome.negative_kind is None
    assert outcome.safe_verdict is False
    assert outcome.risk_contribution is False
    assert outcome.value_allowed is False
    observation = _obs(
        polarity=EvidencePolarity.INCONCLUSIVE, value=None,
        status=CollectionStatus.ERROR, freshness="UNKNOWN",
        collection_outcome=outcome.collection_outcome,
        evidence_polarity=ObservationPolarity.INCONCLUSIVE,
        observation_freshness=ObservationFreshness.NOT_APPLICABLE,
        reason_code=outcome.reason_code, current_observation_credit=False,
    )
    assert not usable_evidence(observation)
    assert not authoritative_negative(observation)


# 12. Private destinations ---------------------------------------------------
@pytest.mark.parametrize("url", [
    "http://127.0.0.1:8080/",
    "http://10.0.0.1/",
    "http://169.254.169.254/latest/meta-data/",
    "file:///etc/passwd",
    "ftp://example.com/",
])
def test_private_destination_is_policy_blocked(url: str) -> None:
    decision = policy_decision_for_destination(url)
    assert decision is not None
    assert decision.collection_outcome is CollectionOutcome.POLICY_BLOCKED
    assert decision.evidence_polarity is ObservationPolarity.INCONCLUSIVE
    assert decision.negative_kind is None
    assert decision.value_allowed is False
    assert decision.safe_verdict is False
    assert decision.risk_contribution is False
    assert policy_decision_for_destination("https://acmecorp.example/") is None


# 13. Tenant isolation -------------------------------------------------------
def test_tenant_isolation_prevents_cross_tenant_corroboration() -> None:
    tenant_a = _obs(tenant_id="tenant-a", provider_record_id="record-1", value="same")
    tenant_b = _obs(tenant_id="tenant-b", provider_record_id="record-1", value="same")
    assert tenant_a.domain == tenant_b.domain
    assert not same_scope(tenant_a, tenant_b)
    assert not are_independent(tenant_a, tenant_b)
    assert not scope_matches(
        tenant_a, scope=EntityScope.DOMAIN,
        key="acmecorp.example", tenant_id="tenant-b",
    )
    conflicting_b = replace(tenant_b, value="different",
                            observation_id="tenant-b-conflict")
    analysis = analyze_conflicts([tenant_a, conflicting_b])
    assert analysis.contradictions == ()
    assert analysis.non_comparable_pairs == 1
    assert not analysis.uncertainty_required
    result = correlate([tenant_a, tenant_b])
    assert result.independence_counts.get("INDEPENDENT", 0) == 0


# 14. Legacy provenance ------------------------------------------------------
def test_legacy_records_stay_legacy_unknown() -> None:
    legacy = make_observation(
        domain="acmecorp.example", evidence_type=EvidenceType.DNS_A,
        dimension=VerificationDimension.DNS, provider_id="dns",
        upstream_source="System DNS", observed_at=NOW, collected_at=NOW,
        polarity=EvidencePolarity.POSITIVE, value="203.0.113.10",
        status=CollectionStatus.OBSERVED, freshness="CURRENT",
    )
    assert legacy.provenance is Provenance.LEGACY_UNKNOWN
    assert legacy.provider_record_id is None
    assert not grants_current_observation_credit(legacy)
    assert legacy.to_dict()["provenance"] == "LEGACY_UNKNOWN"
    modern = _obs()
    assert not are_independent(legacy, modern)
    result = correlate([legacy, modern])
    assert result.independence_counts.get("INDEPENDENT", 0) == 0


# 15. Confusable identities --------------------------------------------------
def test_confusable_identities_are_not_merged_or_corroborated() -> None:
    ascii_domain = _obs(domain="acme.example")
    confusable = _obs(domain="аcmе.example")  # Cyrillic a and e
    assert ascii_domain.domain == "acme.example"
    assert confusable.domain != ascii_domain.domain
    assert entity_identity(
        scope=EntityScope.DOMAIN, key=ascii_domain.domain,
        tenant_id="tenant-a"
    ) != entity_identity(
        scope=EntityScope.DOMAIN, key=confusable.domain,
        tenant_id="tenant-a"
    )
    assert not same_scope(ascii_domain, confusable)
    assert content_fingerprint(ascii_domain) != content_fingerprint(confusable)
    assert evidence_identity(ascii_domain).evidence_id != entity_identity(
        scope=EntityScope.DOMAIN, key=ascii_domain.domain, tenant_id="tenant-a"
    )
    shared_content_a = _obs(provider_id="vt", upstream_source="feed-a", value="abuse")
    shared_content_b = _obs(
        provider_id="urlhaus", upstream_source="feed-b", value="abuse"
    )
    assert shared_content_a.provider_id != shared_content_b.provider_id
    assert content_fingerprint(shared_content_a) == content_fingerprint(shared_content_b)
    assert not are_independent(shared_content_a, shared_content_b)
    source = _obs()
    derived_a = make_derived_observation(
        sources=[source], transform_id="DOMAIN_AGE", transformation_version="1",
        derived_at=NOW, input_scope=["RDAP:acme"], value="1",
    )
    derived_b = make_derived_observation(
        sources=[source], transform_id="SIMILARITY", transformation_version="1",
        derived_at=NOW, input_scope=["RDAP:acme"], value="2",
    )
    assert not are_independent(derived_a, derived_b)


# Additional cross-dimension consistency checks ------------------------------
def test_unresolved_conflicts_preserve_both_sources_and_time() -> None:
    left = _obs(value="203.0.113.10", provider_id="dns-a",
                upstream_source="resolver-a", observed_at=RECENT)
    right = _obs(value="nxdomain", polarity=EvidencePolarity.NEGATIVE,
                 provider_id="dns-b", upstream_source="resolver-b",
                 observed_at=NOW, evidence_polarity=ObservationPolarity.NEGATIVE,
                 negative_kind=NegativeKind.NXDOMAIN,
                 collection_outcome=CollectionOutcome.SUCCESS_WITHOUT_VALUE,
                 current_observation_credit=False)
    analysis = analyze_conflicts([left, right])
    assert analysis.uncertainty_required
    assert analysis.temporal_evolutions == ()
    record = analysis.contradictions[0]
    assert record.kind is ContradictionKind.CONTRADICTORY
    assert record.resolution is ConflictResolution.UNRESOLVED
    assert record.left_source == "resolver-a" and record.right_source == "resolver-b"
    assert record.left_value == "203.0.113.10" and record.right_value == "nxdomain"
    assert record.left_observed_at == RECENT and record.right_observed_at == NOW
    assert set(analysis.unresolved_observation_ids) == {
        left.observation_id, right.observation_id,
    }


def test_inspection_not_found_is_scoped_nodata_not_failure() -> None:
    outcome = map_inspection_item(type(
        "Item", (), {"status": "not_found", "error": None}
    )())
    assert outcome.collection_outcome is CollectionOutcome.SUCCESS_WITHOUT_VALUE
    assert outcome.evidence_polarity is ObservationPolarity.NEGATIVE
    assert outcome.negative_kind is NegativeKind.NODATA
    assert not outcome.safe_verdict
    failed = map_inspection_item(type(
        "Item", (), {"status": "failed", "error": "selector missing"}
    )())
    assert failed.collection_outcome is CollectionOutcome.FAILED
    assert failed.negative_kind is None
    assert not failed.risk_contribution
