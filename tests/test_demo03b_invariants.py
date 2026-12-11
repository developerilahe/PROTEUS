"""DEMO-03B defensive assessment invariants (derived from documented contracts)."""
from __future__ import annotations

import pytest

from core.analysis.confidence import calculate_confidence
from core.analysis.risk import extract_branding_signals, extract_threat_intel_signals
from core.enrichment.models import (
    DomainEnrichment, DnsEnrichment, LookupResult, LookupStatus, Registration,
)
from core.models import DnsFacts
from core.permutations import generate
from core.scoring import analyze_candidate
from core.verification import assess_verification, should_emit_finding


def _candidate(brand: str, domain: str):
    return next(c for c in generate(brand, rank_by_similarity=True) if c.domain.lower() == domain.lower())


def _established_enrichment(domain: str, registrable: str):
    return DomainEnrichment(
        domain=domain, registrable=registrable,
        rdap=LookupResult(status=LookupStatus.FOUND,
                          data=Registration(registration_date="2019-04-02T00:00:00Z",
                                            registrar="Synthetic Registrar Inc."),
                          source="CONTROLLED FIXTURE", checked_at="2026-12-01T00:00:00Z"),
        dns=DnsEnrichment(a=LookupResult(status=LookupStatus.FOUND, data=("203.0.113.10",),
                                         source="CONTROLLED FIXTURE", checked_at="2026-12-01T00:00:00Z")),
    )


def test_missing_evidence_is_neither_safety_nor_maliciousness():
    brand = "acmecorp.com"
    cand = _candidate(brand, "acmecorp-login.com")
    facts = DnsFacts(a_records=(), dns_status="timeout", source="LIVE PUBLIC")
    assessment = assess_verification(brand, cand, facts)
    assert assessment.eligible is False
    assert assessment.polarity.value == "INCONCLUSIVE"
    finding = analyze_candidate(brand, cand, facts, allowlist={brand})
    assert should_emit_finding(finding is not None, assessment) is False
    confidence = calculate_confidence(cand, facts)
    assert any("inconclusive" in m.lower() or "unavailable" in m.lower()
               for m in confidence.missing_evidence)
    assert not any("safe" in f.lower() or "legitimate" in f.lower()
                   for f in confidence.corroborating_factors)


def test_no_evidence_at_all_is_generated_only_not_positive():
    brand = "acmecorp.com"
    cand = _candidate(brand, "acmecorp-login.com")
    assessment = assess_verification(brand, cand, None)
    assert assessment.eligible is False
    assert assessment.polarity.value == "GENERATED_ONLY"
    assert assessment.observation.value == "GENERATED_ONLY"


def test_conflicting_intel_contributes_no_positive_signals():
    signals = extract_threat_intel_signals(
        {"conflicting": True, "blocklists": ["feed-a"], "source": "feed-a",
         "checked_at": "2026-12-01T00:00:00Z"})
    assert signals == []


def test_duplicate_observations_collapsed_not_double_counted():
    from core.intelligence.evidence import (
        EvidencePolarity, EvidenceType, VerificationDimension, correlate, make_observation,
    )

    def _obs():
        return make_observation(
            domain="acmec0rp.example.test", evidence_type=EvidenceType.DNS_A,
            dimension=VerificationDimension.DNS, provider_id="native_dns",
            upstream_source="System DNS", observed_at="2026-12-01T00:00:00Z",
            collected_at="2026-12-01T00:00:00Z", polarity=EvidencePolarity.POSITIVE,
            value="203.0.113.21",
        )

    result = correlate([_obs(), _obs(), _obs()])
    assert result.duplicates_collapsed == 2
    assert len(result.observations) == 1


def test_stale_intel_and_stale_dns_get_no_corroboration():
    assert extract_threat_intel_signals(
        {"stale": True, "blocklists": ["feed-a"], "source": "feed-a",
         "checked_at": "2026-01-01T00:00:00Z"}) == []
    brand = "acmecorp.com"
    cand = _candidate(brand, "acmecorp-login.com")
    stale_facts = DnsFacts(a_records=("203.0.113.21",), source="LIVE PUBLIC",
                           dns_status="resolved", observed_at="2025-06-01T00:00:00Z")
    confidence = calculate_confidence(cand, stale_facts)
    assert not any("Direct DNS resolution confirmed" in f for f in confidence.corroborating_factors)
    assert any("stale" in m.lower() for m in confidence.missing_evidence)


def test_shared_infrastructure_alone_gives_no_ownership_conclusion():
    from core.relationships.eligibility import RelationshipEligibilityGate

    gate = RelationshipEligibilityGate()
    obs = {"observation_id": "o1", "evidence_type": "IP_INFRASTRUCTURE", "status": "OBSERVED",
           "provenance": "PROVIDER_REPORTED", "provider_id": "ipinfo:lite",
           "observation_freshness": "CURRENT", "entity_scope": "HOST",
           "domain": "acmecorp.example.test", "tenant_id": "org-1"}
    decision = gate.evaluate(obs, context={"canonical_entity": "acmecorp.example.test",
                                             "entity_scope": "HOST", "tenant_id": "org-1"})
    assert decision.outcome.value == "CONTEXT_ONLY"
    assert "SHARED_RESOURCE_NO_COMMON_CONTROL" in decision.reason_codes
    assert not decision.supports_strong_claim


def test_brand_similarity_alone_does_not_establish_phishing():
    brand = "acmecorp.com"
    cand = _candidate(brand, "acmec0rp.com")
    # Name pattern only: no facts at all -> heuristic may fire, gate must not emit.
    finding = analyze_candidate(brand, cand, None, allowlist={brand})
    assessment = assess_verification(brand, cand, None)
    assert should_emit_finding(finding is not None, assessment) is False
    assert assessment.polarity.value != "POSITIVE"


def test_legitimate_reference_evidence_is_retained():
    brand = "acmecorp.com"
    cand = _candidate(brand, "acmecorp.co")
    facts = DnsFacts(a_records=("203.0.113.10",), source="CONTROLLED FIXTURE",
                     dns_status="resolved", registrar="Synthetic Registrar Inc.")
    enrichment = _established_enrichment(cand.domain, cand.registrable)
    assessment = assess_verification(brand, cand, facts, enrichment=enrichment)
    assert assessment.registration.value == "REGISTERED"
    assert assessment.eligible is True
    assert assessment.evidence_sources  # registrar/DNS sources retained, not discarded


def test_unsupported_visual_similarity_gives_no_branding_signals():
    signals = extract_branding_signals(
        "acmecorp.com", None, dna={"logo_match": 0.91, "visual_match": 0.85})
    assert signals == []


def test_contradictory_observations_remain_visible():
    brand = "acmecorp.com"
    cand = _candidate(brand, "acmecorp-login.com")
    facts = DnsFacts(a_records=("203.0.113.21",), source="CONTROLLED FIXTURE", dns_status="resolved")
    ti = {"conflicting": True, "blocklists": ["feed-a"], "source": "feed-a",
          "checked_at": "2026-12-01T00:00:00Z"}
    assessment = assess_verification(brand, cand, facts, threat_intel=ti)
    assert assessment.contradictory is True
    assert assessment.intelligence.value == "CONFLICTING"
    assert "Conflicting intelligence retained" in assessment.label


def test_ai_verdicts_stay_separate_from_observed_facts():
    import asyncio
    from core.ai_context import (
        CallableEvidenceSource, ContextPermissions, EvidenceContextBuilder, EvidenceIdentifiers,
    )

    async def loader(**_selectors):
        return {
            "identity": [{"evidence_id": "investigation:inv-1", "source": "persisted_investigation",
                          "scope": "inv-1", "outcome": "complete", "brand": "acmecorp.com"}],
            "legacy_assessment": [{"evidence_id": "assessment:inv-1:acmec0rp.example.test",
                                   "source": "server_generated_legacy_assessment",
                                   "scope": "acmec0rp.example.test", "outcome": "AUTHORITATIVE_LEGACY",
                                   "value": {"threat_risk_tier": "WATCH"}}],
            "network": [{"evidence_id": "obs:1", "source": "synthetic", "provider_id": "synthetic",
                         "scope": "acmec0rp.example.test",
                         "outcome": "OBSERVED", "status": "OBSERVED", "value": {"a_record": "203.0.113.21"}}],
        }

    builder = EvidenceContextBuilder(
        source=CallableEvidenceSource(loader),
        permissions=ContextPermissions(tenant_id="org-1"),
        identifiers=EvidenceIdentifiers(investigation_id="inv-1"),
    )
    context = asyncio.run(builder.build())
    observed_ids = {i["evidence_id"] for i in context.observed_facts}
    verdict_ids = {i["evidence_id"] for i in context.verdicts}
    assert "assessment:inv-1:acmec0rp.example.test" in verdict_ids
    assert "assessment:inv-1:acmec0rp.example.test" not in observed_ids
    assert "obs:1" in observed_ids
