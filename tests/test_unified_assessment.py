"""DIE-10 unified evidence-backed assessment: scenarios A-J.

All inputs are caller-supplied dictionaries. No network, provider activation,
scoring promotion or calibrated weight is involved.
"""
from __future__ import annotations

from dataclasses import FrozenInstanceError

import pytest

from core.assessment import (
    POLICY_VERSION,
    SIGNAL_SEMANTICS,
    BrandRelevance,
    BusinessImpact,
    CorrelationGroup,
    EligibilityDecision,
    EvidenceConfidence,
    EvidenceEligibilityGate,
    EvidenceUse,
    InvestigationPriority,
    ThreatAssessment,
    UnifiedAssessment,
    UnifiedAssessmentEngine,
    group_observations,
)
from core.assessment.policy import (
    RULE_CONFLICT_LOWERS_CERTAINTY,
    RULE_CONTRADICTIONS_PRESERVED,
    RULE_OWNERSHIP_COMPROMISE_NOT_SUPPRESSED,
    RULE_OWNERSHIP_LOOKUP_FAILURE,
    RULE_OWNERSHIP_SAFETY,
    RULE_OWNERSHIP_SCOPE_MISMATCH,
    RULE_OWNERSHIP_UNKNOWN_NOT_NOT_OWNED,
)

ENTITY = "acmecorp-login.example"
ORG = "org-42"
TIME = "2026-11-30T12:00:00+00:00"
CTX = {
    "entity": ENTITY,
    "canonical_entity": ENTITY,
    "entity_scope": "DOMAIN",
    "organization_id": ORG,
    "investigation_id": "inv-die10",
    "evaluated_at": TIME,
}


def _obs(observation_id: str, **overrides) -> dict:
    data = {
        "observation_id": observation_id,
        "domain": ENTITY,
        "canonical_entity": ENTITY,
        "entity_scope": "DOMAIN",
        "tenant_id": ORG,
        "evidence_type": "DNS_A",
        "provider_id": "provider-a",
        "upstream_source": "system-dns",
        "observation_freshness": "CURRENT",
        "collection_outcome": "SUCCESS_WITH_VALUE",
        "provenance": "DIRECT_OBSERVATION",
        "evidence_polarity": "POSITIVE",
        "polarity": "POSITIVE",
        "independence": "UNKNOWN",
        "fingerprint": observation_id,
        "observed_at": TIME,
        "collected_at": TIME,
    }
    data.update(overrides)
    return data


def _assess(observations, **context):
    merged = dict(CTX)
    merged.update(context)
    return UnifiedAssessmentEngine().assess(observations, context=merged)


def _decision(observation, **context):
    merged = dict(CTX)
    merged.update(context)
    return EvidenceEligibilityGate().evaluate(observation, context=merged)


def _abuse(observation_id: str, **overrides) -> dict:
    data = _obs(
        observation_id,
        signal="INDEPENDENT_ABUSE",
        evidence_type="THREAT_REPORT",
        provider_id="reputation-provider",
        upstream_source="independent-feed-" + observation_id,
        independence="INDEPENDENT",
        provider_record_id="record-" + observation_id,
        license_ref="licensed-feed",
        attribution="independent reputation provider",
    )
    data.update(overrides)
    return data


# --- A: brand relevance is separate from threat -------------------------------

def test_scenario_a_strong_relevance_is_not_a_threat_finding() -> None:
    result = _assess([
        _obs("lex-1", signal="SIMILAR_DOMAIN", evidence_type="LEXICAL",
             similarity_pct=98, algorithm_version="norm-v1"),
    ])
    assert result.brand_relevance is BrandRelevance.STRONG
    assert result.threat_assessment is not ThreatAssessment.CONFIRMED_THREAT
    assert result.threat_assessment is not ThreatAssessment.SUSPICIOUS
    assert BusinessImpact.BRAND_IMPERSONATION_EXPOSURE in result.potential_impacts
    assert "R010_BRAND_RELEVANCE_STRONG" in result.rule_ids


# --- B: CONFIRMED_THREAT needs credible independent abuse ---------------------

def test_scenario_b_score_visual_and_form_never_confirm_threat() -> None:
    observations = [
        _obs("lex-2", signal="SIMILAR_DOMAIN", similarity_pct=99,
             evidence_type="LEXICAL", algorithm_version="norm-v1"),
        _obs("shot-2", signal="SCREENSHOT_SIMILARITY", evidence_type="VISUAL_ANALYSIS",
             provider_id="visual", upstream_source="local-visual", match=True),
        _obs("form-2", signal="LOGIN_FORM", evidence_type="WEBSITE_INSPECTION",
             provider_id="inspector", upstream_source="local-inspection",
             fields=[{"type": "password"}]),
    ]
    result = _assess(observations)
    assert result.brand_relevance is BrandRelevance.STRONG
    assert result.threat_assessment in {
        ThreatAssessment.SUSPICIOUS, ThreatAssessment.HIGH_CONCERN
    }
    assert "R024_THREAT_CONFIRMED_INDEPENDENT_ABUSE" not in result.rule_ids


def test_scenario_b_independent_abuse_is_confirmed_with_lineage() -> None:
    result = _assess([_abuse("abuse-1")])
    assert result.threat_assessment is ThreatAssessment.CONFIRMED_THREAT
    assert "R024_THREAT_CONFIRMED_INDEPENDENT_ABUSE" in result.rule_ids


def test_scenario_b_redistributed_abuse_claim_is_not_confirmed() -> None:
    decision = _decision(_abuse("abuse-shared", independence="SHARED_UPSTREAM"))
    assert decision.use is EvidenceUse.CONFIDENCE_ONLY
    assert "NOT_INDEPENDENT_ABUSE" in decision.reason_codes
    result = _assess([_abuse("abuse-shared", independence="SHARED_UPSTREAM")])
    assert result.threat_assessment is not ThreatAssessment.CONFIRMED_THREAT


# --- C: explicit eligibility exclusions, no silent negatives ------------------

@pytest.mark.parametrize(
    "observation, reason",
    [
        (_obs("x-tenant", tenant_id="org-other"), "TENANT_MISMATCH"),
        (_obs("x-entity", domain="other.example", canonical_entity="other.example"), "ENTITY_MISMATCH"),
        (_obs("x-stale", observation_freshness="STALE"), "FRESHNESS_STALE"),
        (_obs("x-fixture", provenance="FIXTURE"), "PROVENANCE_FIXTURE"),
        (_obs("x-generated", provenance="GENERATED_HYPOTHESIS"), "PROVENANCE_GENERATED_HYPOTHESIS"),
        (_obs("x-research", data_use_restrictions=("RESEARCH_ONLY",)), "RESTRICTION_RESEARCH_ONLY"),
        (_obs("x-lineage", provenance="LEGACY_UNKNOWN"), "INCOMPLETE_LINEAGE"),
    ],
)
def test_scenario_c_exclusions_have_explicit_reasons(observation: dict, reason: str) -> None:
    decision = _decision(observation)
    assert decision.use is EvidenceUse.INELIGIBLE
    assert reason in decision.reason_codes
    result = _assess([observation])
    assert observation["observation_id"] in result.excluded_evidence
    assert observation["observation_id"] not in result.eligible_evidence
    assert "INDEPENDENT_ABUSE_EVIDENCE" in result.missing_evidence


def test_scenario_c_timeout_is_unavailable_never_negative() -> None:
    timeout = _obs("timeout-1", signal="TIMEOUT_PROVIDER_FAILURE",
                   collection_outcome="FAILED", status="TIMEOUT",
                   evidence_polarity="INCONCLUSIVE", error_class="timeout")
    decision = _decision(timeout)
    assert decision.use is EvidenceUse.UNAVAILABLE
    assert decision.outcome == "FAILED"
    assert "NO_NEGATIVE_CONVERSION" in decision.reason_codes
    result = _assess([timeout])
    assert "timeout-1" in result.excluded_evidence
    assert "UNAVAILABLE_SOURCES" in result.missing_evidence


# --- D: mandatory observation-family mapping --------------------------------

@pytest.mark.parametrize("signal, expected", sorted(SIGNAL_SEMANTICS.items()))
def test_scenario_d_every_family_maps_to_one_dimension(signal: str, expected: tuple[str, str]) -> None:
    overrides = {}
    if signal == "INDEPENDENT_ABUSE":
        overrides = {
            "evidence_type": "THREAT_REPORT", "independence": "INDEPENDENT",
            "provider_record_id": "r-1", "license_ref": "lic", "attribution": "source",
        }
    if signal == "DERIVED_HISTORICAL_CHANGE":
        overrides = {
            "provenance": "DERIVED", "transform_id": "DOMAIN_AGE",
            "transformation_version": "v1", "derived_from": ("source-1",),
        }
    if signal == "REPUTATION_NO_MATCH":
        overrides = {"negative_kind": "REPUTATION_NO_MATCH"}
    decision = _decision(_obs("map-" + signal, signal=signal, **overrides))
    assert decision.signal == signal
    assert decision.dimension == expected[0]
    assert decision.use.value == expected[1]


# --- E: context-only signals never establish maliciousness --------------------

def test_scenario_e_infrastructure_and_context_only_are_not_malicious() -> None:
    observations = [
        _obs("reg-e", signal="RECENT_REGISTRATION", evidence_type="RDAP_REGISTRATION"),
        _obs("mx-e", signal="MX_RECORD", evidence_type="DNS_MX"),
        _obs("tls-e", signal="VALID_TLS", evidence_type="CERTIFICATE_OBSERVATION",
             shared_certificate=True),
        _obs("asn-e", signal="ASN", evidence_type="IP_INFRASTRUCTURE", asn=64496),
        _obs("country-e", signal="COUNTRY", evidence_type="IP_INFRASTRUCTURE", country="US"),
        _obs("login-e", signal="LOGIN_FORM", evidence_type="WEBSITE_INSPECTION",
             form_type="login"),
        _obs("change-e", signal="DERIVED_HISTORICAL_CHANGE", provenance="DERIVED",
             transform_id="INFRA_INTERPRETATION", transformation_version="v1",
             derived_from=("prior-1",), comparison_outcome="CHANGED"),
    ]
    result = _assess(observations)
    assert result.threat_assessment not in {
        ThreatAssessment.CONFIRMED_THREAT, ThreatAssessment.HIGH_CONCERN,
        ThreatAssessment.SUSPICIOUS,
    }
    assert result.investigation_priority is InvestigationPriority.ROUTINE
    assert "no maliciousness inferred from" in result.explanation
    assert "SHARED_CERTIFICATE_NO_OWNERSHIP" in _decision(observations[2]).reason_codes


# --- F: correlation prevents duplicate credit --------------------------------

@pytest.mark.parametrize("observations", [
    [_obs("perm-1", fingerprint="shared", signal="SIMILAR_DOMAIN", similarity_pct=91),
     _obs("perm-2", fingerprint="shared", signal="SIMILAR_DOMAIN", similarity_pct=91)],
    [_obs("vis-1", signal="SCREENSHOT_SIMILARITY", observation_source_group="shot-1"),
     _obs("vis-2", signal="SCREENSHOT_SIMILARITY", observation_source_group="shot-1",
          algorithm_version="phash-v2"),
     _obs("vis-3", signal="LOGO_FAVICON", observation_source_group="shot-1")],
    [_obs("ocr-1", signal="SCREENSHOT_SIMILARITY", observation_source_group="ocr-dom"),
     _obs("ocr-2", signal="OCR_UNAVAILABLE", observation_source_group="ocr-dom")],
    [_obs("cert-1", signal="VALID_TLS", evidence_type="CERTIFICATE_OBSERVATION",
          fingerprint="cert-a", serial="1"),
     _obs("cert-2", signal="VALID_TLS", evidence_type="CERTIFICATE_OBSERVATION",
          fingerprint="cert-b", serial="2")],
    [_obs("cache-1", fingerprint="cached", reason_code="CACHE_HIT"),
     _obs("cache-2", fingerprint="cached", reason_code="CACHE_HIT")],
    [_abuse("report-1", independence="SHARED_UPSTREAM", upstream_source="shared-feed"),
     _abuse("report-2", independence="SHARED_UPSTREAM", upstream_source="shared-feed")],
    [_obs("infra-1", signal="ASN", evidence_type="IP_INFRASTRUCTURE"),
     _obs("infra-2", signal="COUNTRY", evidence_type="IP_INFRASTRUCTURE", country="US")],
    [_obs("src-1", fingerprint="src-1", signal="DNS_RESOLUTION"),
     _obs("derived-1", signal="DERIVED_HISTORICAL_CHANGE", provenance="DERIVED",
          transform_id="DOMAIN_AGE", transformation_version="v1",
          derived_from=("src-1",))],
])
def test_scenario_f_one_contribution_per_upstream_group(observations: list[dict]) -> None:
    groups = group_observations(observations)
    assert len(groups) == 1
    assert isinstance(groups[0], CorrelationGroup)
    assert groups[0].contribution_count == 1
    result = _assess(observations)
    assert len(result.correlation_groups) == 1


# --- G: contradictions preserved; certainty lowered, not risk maximized ------

def test_scenario_g_conflicts_are_preserved_and_lower_confidence() -> None:
    observations = [
        _obs("conflict-pos", signal="RECENT_REGISTRATION", evidence_type="RDAP_REGISTRATION",
             provider_id="rdap-a", upstream_source="registry-a", value="registered"),
        _obs("conflict-neg", signal="RECENT_REGISTRATION", evidence_type="RDAP_REGISTRATION",
             provider_id="rdap-b", upstream_source="registry-b",
             evidence_polarity="NEGATIVE", polarity="NEGATIVE", value="not registered"),
    ]
    result = _assess(observations)
    assert set(result.contradictory_evidence) == {"conflict-pos", "conflict-neg"}
    assert RULE_CONTRADICTIONS_PRESERVED in result.rule_ids
    assert RULE_CONFLICT_LOWERS_CERTAINTY in result.rule_ids
    assert result.evidence_confidence is not EvidenceConfidence.HIGH
    assert "conflict-pos" not in result.supporting_evidence


def test_scenario_g_conflict_prevents_highest_risk_selection() -> None:
    observations = [
        _abuse("claim-pos"),
        _abuse("claim-neg", evidence_polarity="NEGATIVE", polarity="NEGATIVE"),
    ]
    result = _assess(observations)
    assert result.threat_assessment is ThreatAssessment.HIGH_CONCERN
    assert result.threat_assessment is not ThreatAssessment.CONFIRMED_THREAT
    assert set(result.contradictory_evidence) == {"claim-pos", "claim-neg"}


# --- H: ownership invariants -------------------------------------------------

def test_scenario_h_verified_owner_not_flagged_for_resemblance() -> None:
    result = _assess(
        [_obs("owner-lex", signal="SIMILAR_DOMAIN", similarity_pct=99,
              evidence_type="LEXICAL", algorithm_version="norm-v1")],
        ownership_state="VERIFIED_OWNED",
    )
    assert result.ownership_state == "VERIFIED_OWNED"
    assert result.threat_assessment not in {
        ThreatAssessment.CONFIRMED_THREAT, ThreatAssessment.HIGH_CONCERN,
        ThreatAssessment.SUSPICIOUS,
    }
    assert RULE_OWNERSHIP_SAFETY in result.rule_ids


def test_scenario_h_independent_compromise_is_not_suppressed() -> None:
    result = _assess([_abuse("owner-abuse")], ownership_state="VERIFIED_AUTHORIZED")
    assert result.threat_assessment is ThreatAssessment.CONFIRMED_THREAT
    assert RULE_OWNERSHIP_COMPROMISE_NOT_SUPPRESSED in result.rule_ids


def test_scenario_h_unknown_ownership_is_not_not_owned() -> None:
    result = _assess([_obs("owner-unknown")])
    assert result.ownership_state == "UNKNOWN"
    assert result.ownership_state != "VERIFIED_NOT_OWNED"
    assert RULE_OWNERSHIP_UNKNOWN_NOT_NOT_OWNED in result.rule_ids


def test_scenario_h_parent_ownership_does_not_cover_hosted_tenant() -> None:
    result = _assess(
        [_obs("tenant-1")],
        ownership_state="VERIFIED_OWNED",
        ownership_entity="parent.example",
    )
    assert result.ownership_state == "UNKNOWN"
    assert RULE_OWNERSHIP_SCOPE_MISMATCH in result.rule_ids


def test_scenario_h_lookup_failure_is_not_not_owned() -> None:
    result = _assess([_obs("lookup-1")], ownership_state="LOOKUP_FAILED")
    assert result.ownership_state == "UNKNOWN"
    assert RULE_OWNERSHIP_LOOKUP_FAILURE in result.rule_ids
    result = _assess([_obs("lookup-2")], ownership_state="VERIFIED_NOT_OWNED")
    assert result.ownership_state == "VERIFIED_NOT_OWNED"


# --- I: visual and temporal conservatism -------------------------------------

def test_scenario_i_screenshot_hash_and_logo_are_supporting_only() -> None:
    shot = _obs("visual-shot", signal="SCREENSHOT_SIMILARITY",
                evidence_type="VISUAL_ANALYSIS", match=True)
    logo = _obs("visual-logo", signal="LOGO_FAVICON",
                evidence_type="VISUAL_ANALYSIS", match=True)
    assert _decision(shot).use is EvidenceUse.BRAND_ONLY
    assert _decision(logo).use is EvidenceUse.BRAND_ONLY
    result = _assess([shot, logo])
    assert result.brand_relevance is BrandRelevance.WEAK
    assert result.threat_assessment is not ThreatAssessment.CONFIRMED_THREAT
    assert BusinessImpact.BRAND_IMPERSONATION_EXPOSURE in result.potential_impacts


def test_scenario_i_ocr_and_incompatible_references_are_excluded() -> None:
    ocr = _obs("ocr-unavailable", signal="OCR_UNAVAILABLE",
               transform_id="VISUAL_OCR", evidence_type="VISUAL_ANALYSIS")
    ocr_decision = _decision(ocr)
    assert ocr_decision.use is EvidenceUse.UNAVAILABLE
    assert "OCR_UNAVAILABLE" in ocr_decision.reason_codes

    incompatible = _obs("ref-old", signal="SCREENSHOT_SIMILARITY",
                        evidence_type="VISUAL_ANALYSIS", reference_version="ref-v1")
    ref_decision = _decision(incompatible, reference_version="ref-v2")
    assert ref_decision.use is EvidenceUse.INELIGIBLE
    assert "INCOMPARABLE_REFERENCE_VERSION" in ref_decision.reason_codes


def test_scenario_i_timeout_not_removal_and_change_not_escalation() -> None:
    scoped_absence = _decision(_obs("nx-1", signal="AUTHORITATIVE_NEGATIVE",
                                    negative_kind="NXDOMAIN", evidence_polarity="NEGATIVE",
                                    status="NO_RECORD"))
    assert scoped_absence.use is EvidenceUse.CONFIDENCE_ONLY
    assert "SCOPED_ABSENCE_NOT_CLEAN_VINDICATION" in scoped_absence.reason_codes
    renewal = _decision(_obs("renew-1", signal="VALID_TLS",
                             evidence_type="CERTIFICATE_OBSERVATION",
                             comparison_outcome="CHANGED"), comparator_kind="TLS")
    assert renewal.eligible
    result = _assess([
        _obs("nx-1", signal="AUTHORITATIVE_NEGATIVE", negative_kind="NXDOMAIN",
             evidence_polarity="NEGATIVE", status="NO_RECORD"),
        _obs("renew-1", signal="VALID_TLS", evidence_type="CERTIFICATE_OBSERVATION",
             comparison_outcome="CHANGED"),
    ], comparator_kind="TLS")
    assert result.threat_assessment is ThreatAssessment.NO_ADVERSE_EVIDENCE_OBSERVED
    assert result.threat_assessment is not ThreatAssessment.HIGH_CONCERN
    assert "not a safety verdict" in result.explanation


# --- J: uncalibrated, no AI conclusions, deterministic ------------------------

def test_scenario_j_deterministic_and_frozen() -> None:
    observations = [
        _obs("det-2", signal="SIMILAR_DOMAIN", similarity_pct=92,
             evidence_type="LEXICAL", algorithm_version="norm-v1"),
        _abuse("det-abuse"),
    ]
    first = _assess(observations)
    second = _assess(list(reversed(observations)))
    assert isinstance(first, UnifiedAssessment)
    assert first.assessment_id == second.assessment_id
    assert first.to_dict() == second.to_dict()
    with pytest.raises(FrozenInstanceError):
        first.threat_assessment = ThreatAssessment.CONFIRMED_THREAT  # type: ignore[misc]


def test_scenario_j_no_probability_no_calibration_claim() -> None:
    result = _assess([_abuse("cal-abuse")])
    assert result.policy_version == POLICY_VERSION
    assert result.calibration_status == "UNCALIBRATED_POLICY"
    assert "R090_CALIBRATION_UNCALIBRATED_POLICY" in result.rule_ids
    assert "R091_NO_AI_CONCLUSIONS_NO_PROBABILITIES" in result.rule_ids
    payload = result.to_dict()
    assert not any("probability" in key or "score" in key or "weight" in key for key in payload)
    assert "no score, probability or AI-generated conclusion" in result.explanation


def test_scenario_j_version_is_part_of_assessment_identity() -> None:
    from core.assessment import AssessmentPolicy

    observations = [_obs("version-1", signal="DNS_RESOLUTION")]
    ctx = dict(CTX)
    baseline = UnifiedAssessmentEngine().assess(observations, context=ctx)
    custom = UnifiedAssessmentEngine(
        policy=AssessmentPolicy(version="die10-test-version")
    ).assess(observations, context=ctx)
    assert custom.policy_version == "die10-test-version"
    assert custom.assessment_id != baseline.assessment_id
    assert custom.to_dict()["calibration_status"] == "UNCALIBRATED_POLICY"


def test_scenario_j_empty_evidence_is_insufficient_not_safe() -> None:
    result = _assess([])
    assert result.threat_assessment is ThreatAssessment.INSUFFICIENT_EVIDENCE
    assert result.evidence_confidence is EvidenceConfidence.UNKNOWN
    assert result.investigation_priority is InvestigationPriority.ROUTINE
    assert "INDEPENDENT_ABUSE_EVIDENCE" in result.missing_evidence
