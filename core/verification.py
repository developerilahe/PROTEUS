"""Verification-first domain assessment (CP9.1B).

This module decides whether a generated candidate has credible evidence of
being an observed domain entity. It deliberately keeps registration, DNS,
website activity and intelligence states independent: a DNS answer never
implies registration, NXDOMAIN never implies non-registration, a historical
certificate never implies current activity, and a missing reputation match
never implies safety.

No network calls and no new provider dependencies are introduced here.
"""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Any, Mapping

from .enrichment.models import DomainEnrichment, LookupStatus
from .models import Candidate, DnsFacts


class RegistrationState(str, Enum):
    REGISTERED = "REGISTERED"
    NOT_REGISTERED = "NOT_REGISTERED"
    UNKNOWN = "UNKNOWN"


class DnsState(str, Enum):
    RESOLVING = "RESOLVING"
    NON_RESOLVING = "NON_RESOLVING"
    UNKNOWN = "UNKNOWN"


class WebsiteState(str, Enum):
    ACTIVE = "ACTIVE"
    INACTIVE = "INACTIVE"
    NOT_CHECKED = "NOT_CHECKED"
    UNKNOWN = "UNKNOWN"


class IntelligenceState(str, Enum):
    REPORTED_ABUSE = "REPORTED_ABUSE"
    NO_KNOWN_REPORT = "NO_KNOWN_REPORT"
    UNAVAILABLE = "UNAVAILABLE"
    CONFLICTING = "CONFLICTING"


class ObservationClass(str, Enum):
    CURRENT_OBSERVATION = "CURRENT_OBSERVATION"
    HISTORICAL_OBSERVATION = "HISTORICAL_OBSERVATION"
    GENERATED_ONLY = "GENERATED_ONLY"
    INCONCLUSIVE = "INCONCLUSIVE"
    # Compatibility value for persisted/history findings created before CP9.1B.
    LEGACY_UNKNOWN = "LEGACY_UNKNOWN"


class EvidencePolarity(str, Enum):
    """What an observation says about existence, independent of risk."""

    POSITIVE = "POSITIVE"        # domain/infrastructure positively observed
    NEGATIVE = "NEGATIVE"        # authoritative negative only (e.g. NXDOMAIN)
    INCONCLUSIVE = "INCONCLUSIVE"
    GENERATED_ONLY = "GENERATED_ONLY"
    LEGACY = "LEGACY"            # pre-CP9.1B finding


class EvidenceDisposition(str, Enum):
    EVIDENCE_BACKED_FINDING = "EVIDENCE_BACKED_FINDING"
    DISCOVERY_CANDIDATE = "DISCOVERY_CANDIDATE"


@dataclass(frozen=True)
class VerificationAssessment:
    registration: RegistrationState
    dns: DnsState
    website: WebsiteState
    intelligence: IntelligenceState
    observation: ObservationClass
    eligible: bool
    reason: str
    label: str
    evidence_sources: tuple[str, ...] = ()
    certificate_observed: bool = False
    contradictory: bool = False
    provenance: str = "unknown"
    polarity: EvidencePolarity = EvidencePolarity.LEGACY


def _registration_state(enrichment: DomainEnrichment | None) -> RegistrationState:
    if enrichment is None:
        return RegistrationState.UNKNOWN
    status = enrichment.rdap.status
    if status is LookupStatus.FOUND:
        return RegistrationState.REGISTERED
    if status is LookupStatus.NO_RECORDS:
        return RegistrationState.NOT_REGISTERED
    # Timeout, outage, rate limit and not-collected all remain UNKNOWN.
    return RegistrationState.UNKNOWN


def _dns_state(facts: DnsFacts | None) -> DnsState:
    if facts is None:
        return DnsState.UNKNOWN
    status = (facts.dns_status or "unknown").lower()
    if status == "resolved" or facts.is_live:
        return DnsState.RESOLVING
    if status in {"nxdomain", "nodata"}:
        return DnsState.NON_RESOLVING
    return DnsState.UNKNOWN


def _website_state(inspection: Mapping[str, Any] | None) -> WebsiteState:
    if not inspection:
        return WebsiteState.NOT_CHECKED
    if inspection.get("final_url") or inspection.get("title"):
        return WebsiteState.ACTIVE
    if inspection.get("inactive") or inspection.get("http_status", 0) >= 400:
        return WebsiteState.INACTIVE
    # A timeout or other fetch error is inconclusive, never inactive.
    return WebsiteState.UNKNOWN


def _intelligence_state(
    threat_intel: Mapping[str, Any] | None,
    enrichment: DomainEnrichment | None,
) -> tuple[IntelligenceState, bool]:
    """Return (state, is_stale_report)."""
    if not threat_intel:
        if (
            enrichment is not None
            and enrichment.reputation.status is LookupStatus.NO_RECORDS
        ):
            return IntelligenceState.NO_KNOWN_REPORT, False
        return IntelligenceState.UNAVAILABLE, False
    if threat_intel.get("conflicting"):
        return IntelligenceState.CONFLICTING, False
    status = str(threat_intel.get("status") or "")
    stale = bool(threat_intel.get("stale"))
    if (
        threat_intel.get("blocklists")
        or (threat_intel.get("malicious_votes") or 0) > 0
        or threat_intel.get("tags")
    ):
        return IntelligenceState.REPORTED_ABUSE, stale
    if status == "no_records":
        return IntelligenceState.NO_KNOWN_REPORT, False
    return IntelligenceState.UNAVAILABLE, False


def _evidence_sources(
    facts: DnsFacts | None,
    enrichment: DomainEnrichment | None,
    threat_intel: Mapping[str, Any] | None,
    inspection: Mapping[str, Any] | None,
) -> tuple[str, ...]:
    sources: list[str] = []
    if enrichment is not None:
        for result in (
            enrichment.rdap,
            enrichment.dns.a,
            enrichment.reputation,
            enrichment.certificates,
        ):
            # Only actual observations (positive or authoritative negative)
            # count as evidence sources. Failed/unavailable providers are
            # coverage gaps, not supporting sources.
            if result.status in {LookupStatus.FOUND, LookupStatus.NO_RECORDS} and result.source:
                sources.append(result.source)
    if threat_intel and threat_intel.get("source"):
        sources.append(str(threat_intel["source"]))
    if inspection:
        sources.append("stub:browser" if inspection.get("stub") else "browser")
    if facts is not None and not sources:
        sources.append(facts.source or "dns")
    # Stable, deduplicated order.
    return tuple(dict.fromkeys(sources))


def _provider_failure(
    facts: DnsFacts | None, enrichment: DomainEnrichment | None
) -> bool:
    if facts is not None:
        status = (facts.dns_status or "").lower()
        if status in {"timeout", "servfail", "refused", "lookup_failed",
                      "source_unavailable", "unknown"}:
            return True
    if enrichment is None:
        return False
    failed = {
        LookupStatus.LOOKUP_FAILED,
        LookupStatus.SOURCE_UNAVAILABLE,
    }
    return any(
        result.status in failed
        for result in (
            enrichment.rdap,
            enrichment.dns.a,
            enrichment.reputation,
            enrichment.certificates,
        )
    )


def assess_verification(
    brand: str,
    candidate: Candidate,
    facts: DnsFacts | None,
    enrichment: DomainEnrichment | None = None,
    threat_intel: Mapping[str, Any] | None = None,
    inspection: Mapping[str, Any] | None = None,
) -> VerificationAssessment:
    """Derive independent verification states and finding eligibility."""
    registration = _registration_state(enrichment)
    dns = _dns_state(facts)
    website = _website_state(inspection)
    intelligence, stale_report = _intelligence_state(threat_intel, enrichment)

    certificate_observed = bool(
        enrichment is not None
        and enrichment.certificates.status is LookupStatus.FOUND
        and enrichment.certificates.data
    )

    current = (
        registration in (RegistrationState.REGISTERED, RegistrationState.NOT_REGISTERED)
        or dns in (DnsState.RESOLVING, DnsState.NON_RESOLVING)
        or website in (WebsiteState.ACTIVE, WebsiteState.INACTIVE)
        or (intelligence is IntelligenceState.REPORTED_ABUSE and not stale_report)
    )
    historical = stale_report or certificate_observed
    failure = _provider_failure(facts, enrichment)

    if current:
        observation = ObservationClass.CURRENT_OBSERVATION
    elif historical:
        observation = ObservationClass.HISTORICAL_OBSERVATION
    elif failure:
        observation = ObservationClass.INCONCLUSIVE
    else:
        observation = ObservationClass.GENERATED_ONLY

    eligible = current or historical

    # Negative observations are evidence, but they never prove current
    # existence or maliciousness. Keep their polarity machine-readable so
    # consumers cannot mistake NXDOMAIN/RDAP-404 for a live threat.
    positive = (
        registration is RegistrationState.REGISTERED
        or dns is DnsState.RESOLVING
        or website is WebsiteState.ACTIVE
        or (intelligence is IntelligenceState.REPORTED_ABUSE and not stale_report)
        or certificate_observed
    )
    negative = (
        registration is RegistrationState.NOT_REGISTERED
        or dns is DnsState.NON_RESOLVING
        or website is WebsiteState.INACTIVE
    )
    if positive:
        polarity = EvidencePolarity.POSITIVE
    elif negative:
        polarity = EvidencePolarity.NEGATIVE
    elif observation is ObservationClass.INCONCLUSIVE:
        polarity = EvidencePolarity.INCONCLUSIVE
    else:
        polarity = EvidencePolarity.GENERATED_ONLY

    if observation is ObservationClass.GENERATED_ONLY:
        label = "Generated candidate — not independently observed"
        reason = "No registration, DNS, certificate, website or reputation observation"
    elif observation is ObservationClass.INCONCLUSIVE:
        label = "Verification inconclusive — no usable observation"
        reason = "Verification sources failed or timed out; state remains unknown"
    elif observation is ObservationClass.HISTORICAL_OBSERVATION:
        label = "Historical observation — current activity unknown"
        reason = "Only historical certificate or stale reputation evidence is available"
    else:
        parts: list[str] = []
        if registration is RegistrationState.REGISTERED:
            parts.append("Registration verified")
        elif registration is RegistrationState.NOT_REGISTERED:
            parts.append("Registry reports domain not registered")
        if dns is DnsState.RESOLVING:
            parts.append("DNS resolution observed")
        elif dns is DnsState.NON_RESOLVING:
            parts.append("No DNS resolution observed at verification time")
        if website is WebsiteState.ACTIVE:
            parts.append("Website activity observed")
        elif website is WebsiteState.INACTIVE:
            parts.append("Website inactive at verification time")
        if intelligence is IntelligenceState.REPORTED_ABUSE:
            parts.append("Abuse reported by source")
        elif intelligence is IntelligenceState.CONFLICTING:
            parts.append("Conflicting intelligence retained")
        elif intelligence is IntelligenceState.NO_KNOWN_REPORT:
            parts.append("No known report from queried source")
        label = "; ".join(parts) or "Domain observation recorded"
        reason = "At least one authoritative or independently sourced observation exists"

    provenance = "unknown"
    if facts is not None:
        provenance = "fixture" if facts.source != "LIVE PUBLIC" else "live"

    return VerificationAssessment(
        registration=registration,
        dns=dns,
        website=website,
        intelligence=intelligence,
        observation=observation,
        eligible=eligible,
        reason=reason,
        label=label,
        evidence_sources=_evidence_sources(facts, enrichment, threat_intel, inspection),
        certificate_observed=certificate_observed,
        contradictory=intelligence is IntelligenceState.CONFLICTING,
        provenance=provenance,
        polarity=polarity,
    )


def budget_exhausted_assessment() -> VerificationAssessment:
    """Verification was not attempted because the request budget was exhausted.

    This is deliberately INCONCLUSIVE, never GENERATED_ONLY: the candidate was
    selected for verification but could not be checked.
    """
    return VerificationAssessment(
        registration=RegistrationState.UNKNOWN,
        dns=DnsState.UNKNOWN,
        website=WebsiteState.NOT_CHECKED,
        intelligence=IntelligenceState.UNAVAILABLE,
        observation=ObservationClass.INCONCLUSIVE,
        eligible=False,
        reason="Verification request budget exhausted before this candidate was checked",
        label="Verification not performed — request budget exhausted",
        evidence_sources=(),
        provenance="unknown",
        polarity=EvidencePolarity.INCONCLUSIVE,
    )


def should_emit_finding(has_heuristic_finding: bool, assessment: VerificationAssessment) -> bool:
    """Backend-controlled gate: heuristics alone are never enough."""
    return has_heuristic_finding and assessment.eligible


def disposition(assessment: VerificationAssessment) -> EvidenceDisposition:
    return (
        EvidenceDisposition.EVIDENCE_BACKED_FINDING
        if assessment.eligible
        else EvidenceDisposition.DISCOVERY_CANDIDATE
    )
