"""Normalize existing provider results into EvidenceObservation records.

These adapters do not call providers. They translate the project's existing
``LookupResult``/``DnsFacts``/``DomainEnrichment`` types into the normalized
evidence model, preserving original observation timestamps and attribution.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any, Mapping

from core.enrichment.models import (
    DnsEnrichment,
    DomainEnrichment,
    LookupResult,
    LookupStatus,
)
from core.models import DnsFacts
from core.verification import EvidencePolarity

from .freshness import DEFAULT_TTL_SECONDS as EVIDENCE_TTL_SECONDS
from .freshness import FreshnessState, freshness_for_evidence
from .evidence import (
    CollectionStatus,
    EvidenceObservation,
    EvidenceType,
    VerificationDimension,
    make_observation,
)

# Single TTL policy lives in core.intelligence.freshness; this alias preserves
# the existing public name used by adapters and tests.
EMPTY_RESULT_TTL_SECONDS = 60


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _expires_at(observed_at: str | None, evidence_type: EvidenceType, *, empty: bool = False) -> str | None:
    if not observed_at:
        return None
    try:
        moment = datetime.fromisoformat(observed_at.replace("Z", "+00:00"))
    except ValueError:
        return None
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    ttl = EMPTY_RESULT_TTL_SECONDS if empty else EVIDENCE_TTL_SECONDS.get(evidence_type, 300)
    return (moment + timedelta(seconds=ttl)).isoformat()


def _status_and_polarity(result: LookupResult) -> tuple[CollectionStatus, EvidencePolarity, bool]:
    if result.status is LookupStatus.FOUND:
        return CollectionStatus.OBSERVED, EvidencePolarity.POSITIVE, False
    if result.status is LookupStatus.NO_RECORDS:
        return CollectionStatus.NO_RECORD, EvidencePolarity.NEGATIVE, True
    if result.status is LookupStatus.NOT_COLLECTED:
        return CollectionStatus.NOT_COLLECTED, EvidencePolarity.INCONCLUSIVE, True
    if result.http_status == 429 or "rate" in (result.detail or "").lower():
        return CollectionStatus.RATE_LIMITED, EvidencePolarity.INCONCLUSIVE, True
    if "timeout" in (result.detail or "").lower():
        return CollectionStatus.TIMEOUT, EvidencePolarity.INCONCLUSIVE, True
    return CollectionStatus.ERROR, EvidencePolarity.INCONCLUSIVE, True


def _lookup_observation(
    *,
    domain: str,
    evidence_type: EvidenceType,
    dimension: VerificationDimension,
    result: LookupResult | None,
    provider_id: str,
    collected_at: str,
    from_cache: bool = False,
    scan_started_at: str | None = None,
    value_formatter=None,
) -> EvidenceObservation | None:
    if result is None or result.status is LookupStatus.NOT_COLLECTED:
        return None
    status, polarity, empty = _status_and_polarity(result)
    # A cached LookupResult retains its original checked_at. If it predates
    # this scan, it was not collected fresh during this scan.
    cached = from_cache or (
        bool(scan_started_at and result.checked_at and result.checked_at < scan_started_at)
    )
    if cached and status is CollectionStatus.OBSERVED:
        status = CollectionStatus.CACHE_HIT
    raw_value = result.data
    if value_formatter and raw_value is not None:
        value = value_formatter(raw_value)
    elif raw_value is None:
        value = result.detail
    else:
        value = str(raw_value)
    expires_at = _expires_at(result.checked_at, evidence_type, empty=empty)
    freshness = freshness_for_evidence(
        evidence_type,
        observed_at=result.checked_at,
        expires_at=expires_at,
        ttl_seconds=(
            EMPTY_RESULT_TTL_SECONDS if empty
            else EVIDENCE_TTL_SECONDS.get(evidence_type)
        ),
    )
    # A failed/timed-out lookup is not a historical observation. Never label
    # it HISTORICAL just because the evidence type is CT.
    if status not in {CollectionStatus.OBSERVED, CollectionStatus.CACHE_HIT}:
        freshness = FreshnessState.UNKNOWN
    return make_observation(
        domain=domain,
        evidence_type=evidence_type,
        dimension=dimension,
        provider_id=provider_id or "unknown",
        upstream_source=result.source or provider_id or "unknown",
        observed_at=result.checked_at,
        collected_at=collected_at,
        expires_at=expires_at,
        freshness=freshness.value,
        polarity=polarity,
        value=value[:256] if value else None,
        status=status,
        error_class=result.detail if polarity is EvidencePolarity.INCONCLUSIVE else None,
        observation_identity=result.detail,
        raw_ref=None,
    )


def _format_records(value: Any) -> str:
    if isinstance(value, (list, tuple)):
        return ", ".join(str(item) for item in value[:4])
    return str(value)


def observations_from_enrichment(
    domain: str,
    *,
    enrichment: DomainEnrichment | None = None,
    facts: DnsFacts | None = None,
    threat_intel: Mapping[str, Any] | None = None,
    inspection: Mapping[str, Any] | None = None,
    collected_at: str | None = None,
    from_cache: bool = False,
    scan_started_at: str | None = None,
) -> list[EvidenceObservation]:
    """Build all available observations from one already-collected result set."""
    collected = collected_at or _now()
    out: list[EvidenceObservation] = []
    if enrichment is not None:
        dns: DnsEnrichment = enrichment.dns
        for evidence_type, result, formatter in (
            (EvidenceType.DNS_A, dns.a, _format_records),
            (EvidenceType.DNS_AAAA, dns.aaaa, _format_records),
            (EvidenceType.DNS_MX, dns.mx, _format_records),
            (EvidenceType.DNS_NS, dns.ns, _format_records),
        ):
            observation = _lookup_observation(
                domain=domain, evidence_type=evidence_type, dimension=VerificationDimension.DNS,
                result=result, provider_id=(result.source or "dns").split(":")[0],
                collected_at=collected, from_cache=from_cache,
                scan_started_at=scan_started_at, value_formatter=formatter,
            )
            if observation:
                out.append(observation)

        registration = _lookup_observation(
            domain=domain, evidence_type=EvidenceType.RDAP_REGISTRATION,
            dimension=VerificationDimension.REGISTRATION,
            result=enrichment.rdap,
            provider_id=(enrichment.rdap.source or "rdap").split(":")[0],
            collected_at=collected, from_cache=from_cache,
            scan_started_at=scan_started_at,
            value_formatter=lambda data: getattr(data, "registrar", None) or "recorded",
        )
        if registration:
            out.append(registration)

        certificates = _lookup_observation(
            domain=domain, evidence_type=EvidenceType.CERTIFICATE_OBSERVATION,
            dimension=VerificationDimension.CERTIFICATE,
            result=enrichment.certificates,
            provider_id=(enrichment.certificates.source or "ct").split(":")[0],
            collected_at=collected, from_cache=from_cache,
            scan_started_at=scan_started_at,
            value_formatter=lambda rows: ", ".join(
                sorted({name for cert in rows for name in cert.names})[:4]
            ) if rows else "certificate observed",
        )
        if certificates:
            out.append(certificates)

        # IP registration/PTR evidence was previously collected but discarded.
        for infrastructure in enrichment.infrastructure:
            for result in (infrastructure.registration, infrastructure.ptr):
                observation = _lookup_observation(
                    domain=infrastructure.address,
                    evidence_type=EvidenceType.IP_INFRASTRUCTURE,
                    dimension=VerificationDimension.DNS,
                    result=result,
                    provider_id=(result.source or "infrastructure").split(":")[0],
                    collected_at=collected, from_cache=from_cache,
                    scan_started_at=scan_started_at,
                    value_formatter=_format_records,
                )
                if observation:
                    out.append(observation)

    if threat_intel:
        positive = bool(
            threat_intel.get("blocklists")
            or (threat_intel.get("malicious_votes") or 0) > 0
            or threat_intel.get("tags")
        )
        status = (
            CollectionStatus.OBSERVED if positive
            else CollectionStatus.NO_RECORD
            if threat_intel.get("status") == "no_records"
            else CollectionStatus.ERROR
        )
        polarity = (
            EvidencePolarity.POSITIVE if positive
            else EvidencePolarity.NEGATIVE
            if status is CollectionStatus.NO_RECORD
            else EvidencePolarity.INCONCLUSIVE
        )
        # Prefer the provider's original analysis time when it is available.
        observed_at = (
            threat_intel.get("last_analysis_at") or threat_intel.get("checked_at")
        )
        source = str(threat_intel.get("source") or "threat-intelligence")
        report_expires = _expires_at(observed_at, EvidenceType.THREAT_REPORT)
        report_freshness = freshness_for_evidence(
            EvidenceType.THREAT_REPORT,
            observed_at=observed_at,
            expires_at=report_expires,
        )
        out.append(make_observation(
            domain=domain,
            evidence_type=EvidenceType.THREAT_REPORT,
            dimension=VerificationDimension.INTELLIGENCE,
            provider_id=source.split(":")[0],
            upstream_source=source,
            observed_at=observed_at,
            collected_at=collected,
            expires_at=report_expires,
            freshness=(
                "STALE" if threat_intel.get("stale") else report_freshness.value
            ),
            polarity=polarity,
            value="abuse reported" if positive else "no known report",
            status=status,
            error_class="stale report" if threat_intel.get("stale") else None,
            observation_identity=str(threat_intel.get("fingerprint") or ""),
        ))

    if inspection and (inspection.get("final_url") or inspection.get("title")):
        out.append(make_observation(
            domain=domain,
            evidence_type=EvidenceType.WEBSITE_INSPECTION,
            dimension=VerificationDimension.WEBSITE,
            provider_id="browser",
            upstream_source="local-inspection",
            observed_at=inspection.get("timestamp"),
            collected_at=collected,
            expires_at=_expires_at(inspection.get("timestamp"), EvidenceType.WEBSITE_INSPECTION),
            freshness=freshness_for_evidence(
                EvidenceType.WEBSITE_INSPECTION,
                observed_at=inspection.get("timestamp"),
            ).value,
            polarity=EvidencePolarity.POSITIVE,
            value=str(inspection.get("final_url") or inspection.get("title"))[:256],
            status=CollectionStatus.OBSERVED,
        ))

    # Fixture-origin DNS facts carry their own source; never present them as
    # live observations.
    if enrichment is None and facts is not None and facts.source != "LIVE PUBLIC":
        out.append(make_observation(
            domain=domain,
            evidence_type=EvidenceType.DNS_A,
            dimension=VerificationDimension.DNS,
            provider_id="fixture",
            upstream_source=facts.source,
            observed_at=facts.observed_at,
            collected_at=collected,
            expires_at=_expires_at(facts.observed_at, EvidenceType.DNS_A),
            freshness=freshness_for_evidence(
                EvidenceType.DNS_A, observed_at=facts.observed_at
            ).value,
            polarity=EvidencePolarity.LEGACY,
            value=",".join(facts.a_records) if facts.a_records else "no A records",
            status=CollectionStatus.OBSERVED,
        ))
    return out
