"""CP9.1C-2 evidence normalization, correlation and budget tests."""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

import pytest

from core.enrichment.models import (
    DnsEnrichment,
    DomainEnrichment,
    LookupResult,
    LookupStatus,
    Reputation,
)
from core.exporters import CSV_COLUMNS, export_csv, export_json
from core.intelligence.adapters import (
    EVIDENCE_TTL_SECONDS,
    observations_from_enrichment,
)
from core.intelligence.evidence import (
    CollectionStatus,
    EvidenceType,
    SourceIndependence,
    VerificationDimension,
    compute_fingerprint,
    correlate,
    make_observation,
)
from core.intelligence.orchestrator import VerificationScheduler
from core.models import Candidate, DnsFacts
from core.permutations import generate
from core.schemas import EvidenceObservationSchema, FindingSchema
from core.verification import (
    EvidencePolarity,
    ObservationClass,
    budget_exhausted_assessment,
)

CHECKED = "2026-01-15T12:00:00+00:00"
STALE = "2026-01-01T12:00:00+00:00"
COLLECTED = "2026-01-15T12:01:00+00:00"


def _observation(
    *,
    domain="acmecorp.example",
    evidence_type=EvidenceType.DNS_A,
    dimension=VerificationDimension.DNS,
    provider="system-dns",
    upstream="System DNS",
    value="203.0.113.10",
    polarity=EvidencePolarity.POSITIVE,
    observed_at=CHECKED,
    identity=None,
):
    return make_observation(
        domain=domain, evidence_type=evidence_type, dimension=dimension,
        provider_id=provider, upstream_source=upstream,
        observed_at=observed_at, collected_at=COLLECTED,
        polarity=polarity, value=value, observation_identity=identity,
    )


# --- normalized evidence model ----------------------------------------------

def test_fingerprint_is_stable_and_excludes_collection_time() -> None:
    first = _observation()
    second = _observation()
    assert first.fingerprint == second.fingerprint
    assert first.observation_id == second.observation_id
    assert compute_fingerprint(
        "acmecorp.example", EvidenceType.DNS_A, "System DNS", "203.0.113.10", None
    ) == first.fingerprint
    assert _observation(value="203.0.113.11").fingerprint != first.fingerprint
    assert _observation(upstream="Other DNS").fingerprint != first.fingerprint


def test_observation_bounds_and_no_raw_payload() -> None:
    with pytest.raises(ValueError):
        make_observation(
            domain="acmecorp.example", evidence_type=EvidenceType.DNS_A,
            dimension=VerificationDimension.DNS, provider_id="p", upstream_source="u",
            observed_at=CHECKED, collected_at=COLLECTED,
            polarity=EvidencePolarity.POSITIVE, value="x" * 300,
        )
    with pytest.raises(ValueError):
        make_observation(
            domain="acmecorp.example", evidence_type=EvidenceType.DNS_A,
            dimension=VerificationDimension.DNS, provider_id="", upstream_source="u",
            observed_at=CHECKED, collected_at=COLLECTED,
            polarity=EvidencePolarity.POSITIVE,
        )
    observation = _observation()
    assert observation.raw_ref is None
    assert len(json.dumps(observation.to_dict())) < 2000


# --- duplicate correlation and source independence --------------------------

def test_shared_upstream_reports_are_collapsed_not_corroborated() -> None:
    first = _observation(provider="VirusTotal", upstream="shared-feed", identity="r1")
    second = _observation(provider="URLhaus", upstream="shared-feed", identity="r1")
    result = correlate([first, second])
    assert result.duplicates_collapsed == 1
    assert len(result.observations) == 1
    assert result.observations[0].independence is SourceIndependence.SHARED_UPSTREAM


def test_independent_dimensions_are_marked_independent() -> None:
    dns = _observation()
    rdap = _observation(
        evidence_type=EvidenceType.RDAP_REGISTRATION,
        dimension=VerificationDimension.REGISTRATION,
        provider="rdap", upstream="registry", value="registrar",
    )
    result = correlate([dns, rdap])
    assert result.duplicates_collapsed == 0
    assert {obs.independence for obs in result.observations} == {
        SourceIndependence.INDEPENDENT
    }


def test_unknown_lineage_is_not_promoted() -> None:
    left = _observation(provider="a", upstream="unknown-a", identity="1")
    right = _observation(provider="b", upstream="unknown-b", identity="2")
    result = correlate([left, right])
    assert all(
        obs.independence is SourceIndependence.UNKNOWN
        for obs in result.observations
    )
    assert result.independence_counts["UNKNOWN"] == 2


# --- contradiction vs time evolution ----------------------------------------

def test_same_time_conflict_is_contradiction() -> None:
    positive = _observation(value="203.0.113.10", identity="a")
    negative = _observation(
        value="nxdomain", polarity=EvidencePolarity.NEGATIVE, identity="b"
    )
    result = correlate([positive, negative])
    assert len(result.contradictions) == 1
    assert result.contradictions[0].kind.value == "CONTRADICTORY"
    assert result.temporal_evolutions == ()


def test_time_separated_results_are_evolution_not_contradiction() -> None:
    older = _observation(value="203.0.113.10", observed_at=STALE, identity="a")
    newer = _observation(
        value="nxdomain", polarity=EvidencePolarity.NEGATIVE,
        observed_at=CHECKED, identity="b",
    )
    result = correlate([older, newer])
    assert result.contradictions == ()
    assert len(result.temporal_evolutions) == 1
    assert result.temporal_evolutions[0].kind.value == "TEMPORAL_EVOLUTION"


# --- adapters, freshness and cache ------------------------------------------

def test_adapter_maps_lookup_statuses_and_preserves_observation_time() -> None:
    enrichment = DomainEnrichment(
        domain="acmecorp.example", registrable="acmecorp.example",
        dns=DnsEnrichment(
            a=LookupResult(LookupStatus.FOUND, ("203.0.113.10",), "System DNS", CHECKED),
            aaaa=LookupResult(LookupStatus.NO_RECORDS, source="System DNS", checked_at=CHECKED),
            mx=LookupResult(
                LookupStatus.LOOKUP_FAILED, source="System DNS", checked_at=CHECKED,
                detail="timeout",
            ),
        ),
        rdap=LookupResult(
            LookupStatus.FOUND,
            type("R", (), {"registrar": "Stub Registrar"})(),
            "rdap.org", CHECKED,
        ),
    )
    observations = observations_from_enrichment(
        "acmecorp.example", enrichment=enrichment, scan_started_at="2026-01-15T12:05:00+00:00"
    )
    by_type = {obs.evidence_type: obs for obs in observations}
    assert by_type[EvidenceType.DNS_A].status is CollectionStatus.CACHE_HIT
    assert by_type[EvidenceType.DNS_A].observed_at == CHECKED
    assert by_type[EvidenceType.DNS_AAAA].polarity is EvidencePolarity.NEGATIVE
    assert by_type[EvidenceType.DNS_MX].status is CollectionStatus.TIMEOUT
    assert by_type[EvidenceType.RDAP_REGISTRATION].dimension is VerificationDimension.REGISTRATION
    assert by_type[EvidenceType.DNS_A].expires_at is not None
    assert EVIDENCE_TTL_SECONDS[EvidenceType.RDAP_REGISTRATION] > EVIDENCE_TTL_SECONDS[EvidenceType.DNS_A]


def test_rate_limit_is_inconclusive_without_negative_evidence() -> None:
    limited = LookupResult(
        LookupStatus.LOOKUP_FAILED, source="rdap.org", checked_at=CHECKED,
        detail="rate limited", http_status=429, retry_after_seconds=60,
    )
    observation = observations_from_enrichment(
        "acmecorp.example",
        enrichment=DomainEnrichment(
            domain="acmecorp.example", registrable="acmecorp.example", rdap=limited
        ),
    )[0]
    assert observation.status is CollectionStatus.RATE_LIMITED
    assert observation.polarity is EvidencePolarity.INCONCLUSIVE
    assert observation.value != "not registered"


def test_stale_report_preserves_original_analysis_time() -> None:
    observations = observations_from_enrichment(
        "acmecorp.example",
        threat_intel={
            "source": "stub:reputation", "status": "found",
            "checked_at": COLLECTED, "last_analysis_at": STALE,
            "blocklists": ["list"], "stale": True, "fingerprint": "r1",
        },
    )
    report = observations[0]
    assert report.observed_at == STALE
    assert report.error_class == "stale report"
    assert report.polarity is EvidencePolarity.POSITIVE


def test_no_report_is_not_a_safety_claim() -> None:
    observations = observations_from_enrichment(
        "acmecorp.example",
        threat_intel={"source": "stub:reputation", "status": "no_records"},
    )
    assert observations[0].polarity is EvidencePolarity.NEGATIVE
    assert observations[0].value == "no known report"


# --- verification scheduler -------------------------------------------------

def test_scheduler_respects_budget_deduplicates_and_labels_exhaustion() -> None:
    candidates = generate("acmecorp.com", max_candidates=5000, rank_by_similarity=True)
    assert len(candidates) > 10
    plan = VerificationScheduler(max_requests=3).plan(candidates + candidates[:2])
    counters = plan.counters
    assert counters.requests == 3
    assert counters.duplicate_candidates_collapsed == 2
    assert counters.budget_exhausted > 0
    assert counters.retries == 0
    assert len([d for d in plan.decisions if d.action == "verify"]) == 3
    assert all(
        d.reason == "verification request budget exhausted"
        for d in plan.decisions if d.action == "unverified_budget"
    )


def test_scheduler_reuses_existing_evidence_without_request() -> None:
    candidate = generate("acmecorp.com", max_candidates=1)[0]
    observation = _observation(domain=candidate.domain)
    plan = VerificationScheduler(
        max_requests=1,
        known_evidence={candidate.domain: [observation]},
    ).plan([candidate])
    assert plan.counters.requests == 0
    assert plan.counters.cache_hits == 1
    assert plan.decisions[0].from_cache is True


def test_scheduler_is_deterministic_and_priority_preserving() -> None:
    candidates = generate("acmecorp.com", max_candidates=5000, rank_by_similarity=True)
    first = VerificationScheduler(max_requests=8).plan(candidates)
    second = VerificationScheduler(max_requests=8).plan(candidates)
    assert first.decisions == second.decisions
    assert first.counters.to_dict() == second.counters.to_dict()
    assert [d.domain for d in first.decisions] == [c.domain for c in candidates]


def test_budget_exhaustion_is_inconclusive_not_generated_only() -> None:
    assessment = budget_exhausted_assessment()
    assert assessment.observation is ObservationClass.INCONCLUSIVE
    assert assessment.eligible is False
    assert assessment.polarity is EvidencePolarity.INCONCLUSIVE
    assert "not performed" in assessment.label.lower()


# --- API and export compatibility -------------------------------------------

def test_api_exposes_evidence_additively() -> None:
    fields = FindingSchema.model_fields
    assert "evidence_observations" in fields
    assert "evidence_correlation" in fields
    assert "verification_budget" in fields
    schema = EvidenceObservationSchema.from_observation(_observation())
    assert schema.upstream_source == "System DNS"
    assert schema.status == "OBSERVED"


def test_exports_include_evidence_without_raw_payloads() -> None:
    finding = FindingSchema(
        brand="acmecorp.com",
        candidate={**generate("acmecorp.com", max_candidates=1)[0].__dict__,
                   "provenance": {}},
        facts=None, signals=[], tier="LOW", score=0, similarity_pct=0,
        mutation_type="test", status="UNRESOLVED",
        evidence_observations=[EvidenceObservationSchema.from_observation(_observation())],
    )
    payload = json.loads(export_json([finding], brand="acmecorp.com"))
    assert payload["findings"][0]["evidence_observations"][0]["provider_id"] == "system-dns"
    header = export_csv([finding]).splitlines()[0].split(",")
    assert set(header) == set(CSV_COLUMNS)
    assert "evidence_sources" in header
