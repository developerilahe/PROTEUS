"""Provider-independent evidence observations and correlation (CP9.1C-2).

This module normalizes observations from any provider into a single, bounded
semantics. It performs no network I/O and stores no raw provider payloads:
``raw_ref`` is a short opaque reference only. Provider-specific adapters live
elsewhere; this module only understands evidence meaning.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
from enum import Enum
from typing import Any, Iterable, Mapping

from core.normalize import to_ascii
from core.verification import EvidencePolarity

MAX_VALUE_CHARS = 256
MAX_REF_CHARS = 256
# Observations farther apart than this are treated as time evolution rather
# than simultaneous contradiction for current-state claims.
CONTRADICTION_WINDOW_HOURS = 24


class EvidenceType(str, Enum):
    DNS_A = "DNS_A"
    DNS_AAAA = "DNS_AAAA"
    DNS_MX = "DNS_MX"
    DNS_NS = "DNS_NS"
    RDAP_REGISTRATION = "RDAP_REGISTRATION"
    CERTIFICATE_OBSERVATION = "CERTIFICATE_OBSERVATION"
    THREAT_REPORT = "THREAT_REPORT"
    HTTP_RESPONSE = "HTTP_RESPONSE"
    WEBSITE_INSPECTION = "WEBSITE_INSPECTION"
    IP_INFRASTRUCTURE = "IP_INFRASTRUCTURE"


class VerificationDimension(str, Enum):
    REGISTRATION = "REGISTRATION"
    DNS = "DNS"
    WEBSITE = "WEBSITE"
    INTELLIGENCE = "INTELLIGENCE"
    CERTIFICATE = "CERTIFICATE"


class CollectionStatus(str, Enum):
    OBSERVED = "OBSERVED"
    NO_RECORD = "NO_RECORD"
    TIMEOUT = "TIMEOUT"
    ERROR = "ERROR"
    RATE_LIMITED = "RATE_LIMITED"
    NOT_COLLECTED = "NOT_COLLECTED"
    CACHE_HIT = "CACHE_HIT"
    BUDGET_EXHAUSTED = "BUDGET_EXHAUSTED"


class SourceIndependence(str, Enum):
    INDEPENDENT = "INDEPENDENT"
    SHARED_UPSTREAM = "SHARED_UPSTREAM"
    DUPLICATE = "DUPLICATE"
    UNKNOWN = "UNKNOWN"


class ContradictionKind(str, Enum):
    CONTRADICTORY = "CONTRADICTORY"
    TEMPORAL_EVOLUTION = "TEMPORAL_EVOLUTION"


@dataclass(frozen=True)
class EvidenceObservation:
    observation_id: str
    domain: str
    evidence_type: EvidenceType
    dimension: VerificationDimension
    provider_id: str
    upstream_source: str
    observed_at: str | None
    collected_at: str | None
    expires_at: str | None
    polarity: EvidencePolarity
    value: str | None
    status: CollectionStatus
    fingerprint: str
    request_id: str | None = None
    reliability: str | None = None
    error_class: str | None = None
    independence: SourceIndependence = SourceIndependence.UNKNOWN
    raw_ref: str | None = None
    # Derived by core.intelligence.freshness from timestamps; kept as a string
    # here to avoid a circular import with that module.
    freshness: str = "UNKNOWN"

    def __post_init__(self) -> None:
        if self.value is not None and len(self.value) > MAX_VALUE_CHARS:
            raise ValueError("evidence value exceeds bound")
        if self.raw_ref is not None and len(self.raw_ref) > MAX_REF_CHARS:
            raise ValueError("raw reference exceeds bound")
        if not self.provider_id or not self.upstream_source:
            raise ValueError("provider and upstream source are required")

    def to_dict(self) -> dict[str, Any]:
        return {
            "observation_id": self.observation_id,
            "domain": self.domain,
            "evidence_type": self.evidence_type.value,
            "dimension": self.dimension.value,
            "provider_id": self.provider_id,
            "upstream_source": self.upstream_source,
            "observed_at": self.observed_at,
            "collected_at": self.collected_at,
            "expires_at": self.expires_at,
            "polarity": self.polarity.value,
            "value": self.value,
            "status": self.status.value,
            "fingerprint": self.fingerprint,
            "request_id": self.request_id,
            "reliability": self.reliability,
            "error_class": self.error_class,
            "independence": self.independence.value,
            "raw_ref": self.raw_ref,
            "freshness": self.freshness,
        }


def _normalize_domain(domain: str) -> str:
    return to_ascii(domain).lower()


def compute_fingerprint(
    domain: str,
    evidence_type: EvidenceType,
    upstream_source: str,
    value: str | None,
    observation_identity: str | None,
) -> str:
    """Stable identity of the upstream observation, not of the collection act."""
    parts = (
        _normalize_domain(domain),
        evidence_type.value,
        upstream_source.strip().lower(),
        (value or "").strip().lower(),
        (observation_identity or "").strip().lower(),
    )
    digest = hashlib.sha256("\x1f".join(parts).encode("utf-8")).hexdigest()
    return digest[:32]


def make_observation(
    *,
    domain: str,
    evidence_type: EvidenceType,
    dimension: VerificationDimension,
    provider_id: str,
    upstream_source: str,
    observed_at: str | None,
    collected_at: str | None,
    expires_at: str | None = None,
    polarity: EvidencePolarity,
    value: str | None = None,
    status: CollectionStatus = CollectionStatus.OBSERVED,
    request_id: str | None = None,
    reliability: str | None = None,
    error_class: str | None = None,
    observation_identity: str | None = None,
    raw_ref: str | None = None,
    freshness: str = "UNKNOWN",
) -> EvidenceObservation:
    fingerprint = compute_fingerprint(
        domain, evidence_type, upstream_source, value, observation_identity
    )
    observation_id = hashlib.sha256(
        (fingerprint + "|" + (collected_at or "unknown")).encode("utf-8")
    ).hexdigest()[:32]
    return EvidenceObservation(
        observation_id=observation_id,
        domain=_normalize_domain(domain),
        evidence_type=evidence_type,
        dimension=dimension,
        provider_id=provider_id,
        upstream_source=upstream_source,
        observed_at=observed_at,
        collected_at=collected_at,
        expires_at=expires_at,
        polarity=polarity,
        value=value,
        status=status,
        fingerprint=fingerprint,
        request_id=request_id,
        reliability=reliability,
        error_class=error_class,
        raw_ref=raw_ref,
        freshness=freshness,
    )


@dataclass(frozen=True)
class EvidencePair:
    left: str
    right: str
    kind: ContradictionKind
    dimension: VerificationDimension
    reason: str


@dataclass(frozen=True)
class CorrelationResult:
    observations: tuple[EvidenceObservation, ...]
    duplicates_collapsed: int
    independence_counts: dict[str, int]
    contradictions: tuple[EvidencePair, ...]
    temporal_evolutions: tuple[EvidencePair, ...]
    coverage_by_dimension: dict[str, int]
    status_counts: dict[str, int]

    def to_dict(self) -> dict[str, Any]:
        return {
            "observations": [obs.to_dict() for obs in self.observations],
            "duplicates_collapsed": self.duplicates_collapsed,
            "independence_counts": dict(sorted(self.independence_counts.items())),
            "contradictions": [
                {
                    "left": pair.left, "right": pair.right,
                    "kind": pair.kind.value, "dimension": pair.dimension.value,
                    "reason": pair.reason,
                }
                for pair in self.contradictions
            ],
            "temporal_evolutions": [
                {
                    "left": pair.left, "right": pair.right,
                    "kind": pair.kind.value, "dimension": pair.dimension.value,
                    "reason": pair.reason,
                }
                for pair in self.temporal_evolutions
            ],
            "coverage_by_dimension": dict(sorted(self.coverage_by_dimension.items())),
            "status_counts": dict(sorted(self.status_counts.items())),
        }


def _parse_timestamp(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def correlate(observations: Iterable[EvidenceObservation]) -> CorrelationResult:
    """Collapse duplicate upstream records and surface contradictions.

    Independence is conservative: two different provider names are never
    treated as independent when they share a fingerprint or upstream source.
    Different evidence dimensions with different upstream sources are marked
    INDEPENDENT; everything else remains UNKNOWN.
    """
    ordered = sorted(
        observations,
        key=lambda obs: (
            obs.domain, obs.dimension.value, obs.evidence_type.value,
            obs.fingerprint, obs.provider_id, obs.collected_at or "",
        ),
    )
    unique: dict[str, EvidenceObservation] = {}
    duplicates = 0
    fingerprint_providers: dict[str, set[str]] = {}
    upstream_sources: dict[str, set[EvidenceType]] = {}
    for obs in ordered:
        fingerprint_providers.setdefault(obs.fingerprint, set()).add(obs.provider_id)
        upstream_sources.setdefault(
            obs.upstream_source.strip().lower(), set()
        ).add(obs.evidence_type)
        if obs.fingerprint in unique:
            duplicates += 1
            continue
        unique[obs.fingerprint] = obs

    normalized: list[EvidenceObservation] = []
    for obs in unique.values():
        providers = fingerprint_providers.get(obs.fingerprint, set())
        if len(providers) > 1:
            independence = SourceIndependence.SHARED_UPSTREAM
        elif len(upstream_sources.get(obs.upstream_source.strip().lower(), set())) > 1:
            independence = SourceIndependence.SHARED_UPSTREAM
        else:
            # Independent corroboration requires a different dimension from a
            # different upstream. Same-dimension results with unknown lineage
            # stay UNKNOWN rather than being counted as confirmations.
            independent = any(
                other.observation_id != obs.observation_id
                and other.dimension is not obs.dimension
                and other.upstream_source.strip().lower()
                != obs.upstream_source.strip().lower()
                for other in unique.values()
            )
            independence = (
                SourceIndependence.INDEPENDENT
                if independent
                else SourceIndependence.UNKNOWN
            )
        normalized.append(replace(obs, independence=independence))

    contradictions: list[EvidencePair] = []
    temporal: list[EvidencePair] = []
    by_dimension: dict[VerificationDimension, list[EvidenceObservation]] = {}
    for obs in normalized:
        by_dimension.setdefault(obs.dimension, []).append(obs)
    for dimension, group in by_dimension.items():
        for index, left in enumerate(group):
            for right in group[index + 1:]:
                if left.value == right.value and left.polarity == right.polarity:
                    continue
                if left.evidence_type != right.evidence_type:
                    continue
                left_at = _parse_timestamp(left.observed_at)
                right_at = _parse_timestamp(right.observed_at)
                if left_at and right_at:
                    delta = abs(left_at - right_at)
                    if delta > timedelta(hours=CONTRADICTION_WINDOW_HOURS):
                        temporal.append(EvidencePair(
                            left=left.observation_id, right=right.observation_id,
                            kind=ContradictionKind.TEMPORAL_EVOLUTION,
                            dimension=dimension,
                            reason="observations separated in time; may reflect change",
                        ))
                        continue
                contradictions.append(EvidencePair(
                    left=left.observation_id, right=right.observation_id,
                    kind=ContradictionKind.CONTRADICTORY,
                    dimension=dimension,
                    reason="conflicting values or polarity from distinct upstream records",
                ))

    independence_counts: dict[str, int] = {}
    coverage: dict[str, int] = {}
    status_counts: dict[str, int] = {}
    for obs in normalized:
        independence_counts[obs.independence.value] = (
            independence_counts.get(obs.independence.value, 0) + 1
        )
        coverage[obs.dimension.value] = coverage.get(obs.dimension.value, 0) + 1
        status_counts[obs.status.value] = status_counts.get(obs.status.value, 0) + 1

    return CorrelationResult(
        observations=tuple(normalized),
        duplicates_collapsed=duplicates,
        independence_counts=dict(sorted(independence_counts.items())),
        contradictions=tuple(contradictions),
        temporal_evolutions=tuple(temporal),
        coverage_by_dimension=dict(sorted(coverage.items())),
        status_counts=dict(sorted(status_counts.items())),
    )
