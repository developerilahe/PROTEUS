"""Tasks B/C/D — offline replay of historical evidence through production code.

The dataset's phishing/benign label is deliberately NOT passed to any
production function. It is used only to score the output afterwards. All
observations carry their original capture timestamp and are classified with
``now`` fixed at the evaluation cutoff, which prevents future evidence from
being used to simulate an earlier decision.
"""
from __future__ import annotations

from dataclasses import replace
from datetime import datetime

from core.enrichment.models import (
    Certificate,
    DomainEnrichment,
    DnsEnrichment,
    LookupResult,
    LookupStatus,
    Registration,
)
from core.intelligence.assessment import assess_evidence
from core.intelligence.evidence import (
    CollectionStatus,
    EvidenceType,
    VerificationDimension,
    correlate,
    make_observation,
)
from core.intelligence.freshness import classify_freshness
from core.models import Candidate, DnsFacts
from core.normalize import to_ascii
from core.permutations import generate
from core.scoring import analyze_candidate, compute_similarity_pct
from core.verification import (
    EvidencePolarity,
    ObservationClass,
    assess_verification,
    should_emit_finding,
)

from . import candidate_eval, dataset, manifest, metrics, schema

MAX_BENIGN_REPLAY = 500
MAX_OUT_OF_SCOPE_REPLAY = 250
ESCALATION_TIERS = frozenset({"HIGH", "CRITICAL"})


def _label_of(domain: str) -> str:
    return to_ascii(domain).split(".")[0]


def _deterministic_subset(samples: list[schema.DatasetSample], limit: int) -> list[schema.DatasetSample]:
    if len(samples) <= limit:
        return list(samples)
    return sorted(samples, key=lambda item: item.sample_id)[:limit]


def _days_between(start: str | None, end: str | None) -> int | None:
    if not start or not end:
        return None
    try:
        first = datetime.fromisoformat(start.replace("Z", "+00:00"))
        second = datetime.fromisoformat(end.replace("Z", "+00:00"))
    except ValueError:
        return None
    return max(0, (second - first).days)


def _observations(sample: schema.DatasetSample, cutoff: str, domain: str) -> list:
    evidence = sample.historical
    observed = sample.observed_at
    collected = sample.observed_at

    def _freshness(ttl: int, historical: bool = False) -> str:
        return classify_freshness(
            observed_at=observed, collected_at=collected, ttl_seconds=ttl,
            historical=historical, now=cutoff,
        ).value

    result: list[dict] = []
    if evidence.registration_created_at:
        result.append(make_observation(
            domain=domain, evidence_type=EvidenceType.RDAP_REGISTRATION,
            dimension=VerificationDimension.REGISTRATION,
            provider_id="dataset-whois", upstream_source="zenodo-8041387:whois",
            observed_at=observed, collected_at=collected,
            polarity=EvidencePolarity.POSITIVE,
            value=evidence.registrar or "registered",
            status=CollectionStatus.OBSERVED,
            freshness=_freshness(86400, historical=True),
            observation_identity=f"whois:{domain}:{evidence.registration_created_at}",
        ))
    if evidence.ip_addresses:
        result.append(make_observation(
            domain=domain, evidence_type=EvidenceType.DNS_A,
            dimension=VerificationDimension.DNS,
            provider_id="dataset-capture", upstream_source="zenodo-8041387:capture",
            observed_at=observed, collected_at=collected,
            polarity=EvidencePolarity.POSITIVE,
            value=",".join(evidence.ip_addresses[:4]),
            status=CollectionStatus.OBSERVED,
            freshness=_freshness(300, historical=True),
            observation_identity=f"dns:{domain}:{','.join(evidence.ip_addresses[:4])}",
        ))
    if evidence.tls_state == "secure":
        result.append(make_observation(
            domain=domain, evidence_type=EvidenceType.CERTIFICATE_OBSERVATION,
            dimension=VerificationDimension.CERTIFICATE,
            provider_id="dataset-tls", upstream_source="zenodo-8041387:tls",
            observed_at=evidence.tls_not_before or observed,
            collected_at=collected,
            expires_at=evidence.tls_not_after,
            polarity=EvidencePolarity.POSITIVE,
            value=evidence.tls_issuer or "tls observed",
            status=CollectionStatus.OBSERVED,
            freshness=_freshness(604800, historical=True),
            observation_identity=f"tls:{domain}:{evidence.tls_issuer or 'tls'}",
        ))
    return result


def _enrichment(sample: schema.DatasetSample, domain: str) -> tuple[DomainEnrichment, DnsFacts]:
    evidence = sample.historical
    observed = sample.observed_at
    addresses = tuple(evidence.ip_addresses)
    if evidence.registration_created_at:
        rdap = LookupResult(
            LookupStatus.FOUND,
            Registration(
                registration_date=evidence.registration_created_at,
                expiration_date=evidence.registration_expired_at,
                registrar=evidence.registrar,
            ),
            source="zenodo-8041387:whois", checked_at=observed,
            detail="historical archive capture",
        )
    else:
        rdap = LookupResult(
            LookupStatus.SOURCE_UNAVAILABLE, source="zenodo-8041387:whois",
            detail="registration timestamp absent from archive",
        )
    dns_a = (
        LookupResult(LookupStatus.FOUND, addresses, source="zenodo-8041387:capture",
                     checked_at=observed)
        if addresses else
        LookupResult(LookupStatus.SOURCE_UNAVAILABLE,
                     source="zenodo-8041387:capture", detail="no IP in archive")
    )
    certificates = (
        LookupResult(
            LookupStatus.FOUND,
            (Certificate(
                names=(domain,), issuer=evidence.tls_issuer,
                not_before=evidence.tls_not_before, not_after=evidence.tls_not_after,
            ),),
            source="zenodo-8041387:tls", checked_at=observed,
        )
        if evidence.tls_state == "secure" else
        LookupResult(LookupStatus.SOURCE_UNAVAILABLE,
                     source="zenodo-8041387:tls", detail="secure TLS not recorded")
    )
    enrichment = DomainEnrichment(
        domain=to_ascii(domain), registrable=to_ascii(sample.domain),
        rdap=rdap, dns=DnsEnrichment(a=dns_a), certificates=certificates,
        collection_note="historical offline replay; no live provider calls",
    )
    facts = DnsFacts(
        a_records=addresses,
        created_days_ago=_days_between(
            evidence.registration_created_at, observed
        ),
        registrar=evidence.registrar,
        tls_issuer=evidence.tls_issuer,
        tls_not_before=evidence.tls_not_before,
        tls_not_after=evidence.tls_not_after,
        tls_observed_at=observed,
        source="HISTORICAL DATASET",
        dns_status="resolved" if addresses else "unknown",
        observed_at=observed,
    )
    return enrichment, facts


def replay_one(
    sample: schema.DatasetSample,
    *,
    generated: dict[str, list],
    cutoff: str,
) -> dict:
    """Run one sample through verification and scoring without live lookups."""
    official = sample.official_domain or sample.domain
    matches = generated.get(official, [])
    match = next((item for item in matches if item.domain == sample.domain), None)
    if match is not None:
        candidate = match
    else:
        candidate = Candidate(
            domain=sample.domain, ascii_form=to_ascii(sample.domain),
            registrable=to_ascii(sample.domain), family="dataset",
            rule="historical-offline", technique="unknown",
            importance="Medium", weight=50,
            provenance=(("source", "zenodo-8041387"), ("mode", "historical")),
        )
    enrichment, facts = _enrichment(sample, sample.domain)
    observation_objects = _observations(sample, cutoff, sample.domain)
    observations = [item.to_dict() for item in observation_objects]
    correlation = correlate(observation_objects).to_dict()

    heuristic = analyze_candidate(official, candidate, facts)
    verification = assess_verification(
        official, candidate, facts, enrichment=enrichment,
        threat_intel=None, inspection=None,
    )
    eligible = heuristic is not None and should_emit_finding(True, verification)
    # verify() describes status at capture time; replayed evidence is historical
    # relative to the frozen cutoff, so record that explicitly for the scorer.
    verification_payload = dict(verification.__dict__)
    if observations and all(
        item["freshness"] == "HISTORICAL" for item in observations
    ):
        verification_payload["observation"] = ObservationClass.HISTORICAL_OBSERVATION.value
    assessment = None
    if eligible:
        assessment = assess_evidence(
            verification=verification_payload,
            observations=observations,
            correlation=correlation,
            inspection=None,
            candidate=candidate.__dict__,
            similarity_pct=compute_similarity_pct(
                _label_of(official), _label_of(sample.domain)
            ),
            threat_intel=None,
        )
    tier = assessment.threat_risk_tier if assessment else "UNDETERMINED"
    positive = any(
        item["polarity"] == EvidencePolarity.POSITIVE.value
        for item in observations
    )
    negative = any(
        item["status"] == CollectionStatus.NO_RECORD.value
        for item in observations
    )
    existence = (
        "POSITIVE" if positive else "NEGATIVE" if negative else "INCONCLUSIVE_OR_UNKNOWN"
    )
    return {
        "label": sample.label,
        "domain": sample.domain,
        "official_domain": official,
        "generated": match is not None,
        "observation_class": verification_payload["observation"].value
        if isinstance(verification_payload["observation"], ObservationClass)
        else str(verification_payload["observation"]),
        "verification_eligible": eligible,
        "evidence_sources": list(verification.evidence_sources),
        "limitations": list(assessment.limitations) if assessment else [],
        "existence_evidence": existence,
        "observation_count": len(observations),
        "primary_tier": tier,
        "escalated": tier in ESCALATION_TIERS,
        "abstained": tier == "UNDETERMINED",
        "evidence_confidence_level": (
            assessment.evidence_confidence_level if assessment else "INSUFFICIENT"
        ),
        "risk_score": assessment.threat_risk_score if assessment else 0,
        "risk_contributions": [
            item.signal_key for item in assessment.contributions
        ] if assessment else [],
        "assessment_version": assessment.assessment_version if assessment else "none",
    }


def select_replay_samples(samples: list[schema.DatasetSample]) -> dict:
    scoped, _ = candidate_eval.scope_samples(samples)
    lookalikes = [item.sample for item in scoped]
    benign = _deterministic_subset(
        [s for s in samples if s.label == schema.BENIGN and s.official_domain],
        MAX_BENIGN_REPLAY,
    )
    branded_registrable = [
        sample for sample in samples
        if sample.label == schema.PHISHING
        and sample.official_domain
        and (sample.original_domain or sample.domain) == sample.domain
        and sample not in lookalikes
    ]
    out_of_scope = _deterministic_subset(
        branded_registrable, MAX_OUT_OF_SCOPE_REPLAY
    )
    return {
        "lookalike": lookalikes,
        "benign_hard_negative": benign,
        "branded_non_lookalike": out_of_scope,
        "counts": {
            "lookalike": len(lookalikes),
            "benign_hard_negative": len(benign),
            "benign_hard_negative_pool": sum(
                1 for s in samples if s.label == schema.BENIGN and s.official_domain
            ),
            "branded_non_lookalike": len(out_of_scope),
            "branded_non_lookalike_pool": len(branded_registrable),
        },
    }


def evaluate(samples: list[schema.DatasetSample]) -> dict:
    selection = select_replay_samples(samples)
    generated: dict[str, list] = {}
    for sample in (
        selection["lookalike"]
        + selection["benign_hard_negative"]
        + selection["branded_non_lookalike"]
    ):
        official = sample.official_domain or ""
        if official and official not in generated:
            generated[official] = generate(
                official, max_candidates=candidate_eval.MAX_CANDIDATES,
                rank_by_similarity=True,
            )

    replayed: dict[str, list[dict]] = {}
    for group, group_samples in (
        ("lookalike", selection["lookalike"]),
        ("benign_hard_negative", selection["benign_hard_negative"]),
        ("branded_non_lookalike", selection["branded_non_lookalike"]),
    ):
        replayed[group] = [
            replay_one(sample, generated=generated, cutoff=manifest.EVALUATION_CUTOFF)
            for sample in group_samples
        ]

    # Task B: verification behaviour, reported by dataset label.
    verification_by_label: dict[str, dict] = {}
    for label in (schema.PHISHING, schema.BENIGN):
        rows = [
            row for group in replayed.values() for row in group
            if row["label"] == label
        ]
        verification_by_label[label] = {
            "n": len(rows),
            "observation_classes": metrics.distribution(
                row["observation_class"] for row in rows
            ),
            "existence_evidence": metrics.distribution(
                row["existence_evidence"] for row in rows
            ),
            "verification_eligible": sum(1 for row in rows if row["verification_eligible"]),
        }

    # Task C: tier behaviour and escalation confusion, scoped to lookalikes and
    # benign hard negatives. UNDETERMINED is abstention, never "benign".
    classification_rows = (
        replayed["lookalike"] + replayed["benign_hard_negative"]
    )
    decided_rows = [row for row in classification_rows if not row["abstained"]]
    confusion = metrics.confusion(
        (row["label"] == schema.PHISHING, row["escalated"])
        for row in decided_rows
    )
    confusion["denominator_note"] = (
        "Abstentions (UNDETERMINED) are excluded from the confusion matrix and "
        "reported separately; they are never counted as benign."
    )
    abstentions = sum(1 for row in classification_rows if row["abstained"])
    confusion = metrics.with_abstention(confusion, abstentions)
    confusion["classification_population"] = len(classification_rows)
    confusion["abstention_rate"] = metrics.safe_ratio(
        abstentions, len(classification_rows)
    )
    tier_by_label = {
        label: metrics.distribution(
            row["primary_tier"] for row in classification_rows
            if row["label"] == label
        )
        for label in (schema.PHISHING, schema.BENIGN)
    }

    # Task D: stage attribution for eligible malicious lookalikes.
    lookalike_rows = replayed["lookalike"]
    stages = {
        "detected_escalated": 0,
        "failed_generation": 0,
        "failed_verification": 0,
        "failed_classification": 0,
    }
    for row in lookalike_rows:
        if row["escalated"]:
            stages["detected_escalated"] += 1
        elif not row["generated"]:
            stages["failed_generation"] += 1
        elif not row["verification_eligible"]:
            stages["failed_verification"] += 1
        else:
            stages["failed_classification"] += 1
    stages["total"] = len(lookalike_rows)

    return {
        "task": "B_C_D_historical_replay",
        "mode": "offline-historical-replay",
        "cutoff": manifest.EVALUATION_CUTOFF,
        "no_dataset_label_passed_to_production": True,
        "selection": selection["counts"],
        "task_b_verification": verification_by_label,
        "task_c_classification": {
            "note": "Escalation to HIGH/CRITICAL under missing reputation and "
                    "website-behaviour evidence; not a maliciousness accuracy "
                    "claim. UNDETERMINED is counted only as abstention.",
            "primary_tier_by_label": tier_by_label,
            "escalation_confusion": confusion,
            "evidence_confidence_by_label": {
                label: metrics.distribution(
                    row["evidence_confidence_level"] for row in classification_rows
                    if row["label"] == label
                )
                for label in (schema.PHISHING, schema.BENIGN)
            },
            "assessment_versions": metrics.distribution(
                row["assessment_version"] for row in classification_rows
            ),
        },
        "task_d_stage_attribution": stages,
        "false_positive_analysis": {
            "benign_escalated": [
                row["domain"] for row in replayed["benign_hard_negative"]
                if row["escalated"]
            ],
            "top_contribution_signals_among_decided_benign": metrics.distribution(
                signal
                for row in replayed["benign_hard_negative"]
                if not row["abstained"]
                for signal in row["risk_contributions"]
            ),
            "note": "Escalation is defined as HIGH/CRITICAL. LOW and "
                    "UNDETERMINED are not escalations; abstentions are reported "
                    "separately and are not treated as benign findings.",
        },
        "false_negative_analysis": {
            "phishing_not_escalated": sum(
                1 for row in replayed["lookalike"] if not row["escalated"]
            ),
            "stage_attribution": stages,
            "reputation_observations_available": sum(
                1 for row in replayed["lookalike"]
                if "REPORTED_ABUSE" in row["risk_contributions"]
            ),
            "website_behaviour_observations_available": 0,
            "note": "The approved dataset has no reputation or inspected-page "
                    "behaviour observations; the evidence model therefore "
                    "abstains from HIGH/CRITICAL by design.",
        },
        "replayed": replayed,
    }
