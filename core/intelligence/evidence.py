"""Provider-independent evidence observations and correlation (CP9.1C-2).

This module normalizes observations from any provider into a single, bounded
semantics. It performs no network I/O and stores no raw provider payloads:
``raw_ref`` is a short opaque reference only. Provider-specific adapters live
elsewhere; this module only understands evidence meaning.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from enum import Enum
from typing import TYPE_CHECKING, Any, Iterable, Mapping

from core.normalize import to_ascii
from core.verification import EvidencePolarity

if TYPE_CHECKING:
    from .conflicts import ConflictRecord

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
    # DIE-08: local, opt-in visual/behavioural observations. Never a verdict.
    VISUAL_ANALYSIS = "VISUAL_ANALYSIS"
    IP_INFRASTRUCTURE = "IP_INFRASTRUCTURE"
    OWNERSHIP_VERIFICATION = "OWNERSHIP_VERIFICATION"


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


# DIE-03: independent, machine-readable dimensions. They are deliberately
# separate enums: none of them can be reconstructed from another one.
class CollectionOutcome(str, Enum):
    """What happened to the collection attempt, independent of its meaning."""

    SUCCESS_WITH_VALUE = "SUCCESS_WITH_VALUE"
    SUCCESS_WITHOUT_VALUE = "SUCCESS_WITHOUT_VALUE"
    FAILED = "FAILED"
    UNAVAILABLE = "UNAVAILABLE"
    NOT_ATTEMPTED = "NOT_ATTEMPTED"
    POLICY_BLOCKED = "POLICY_BLOCKED"
    UNSUPPORTED = "UNSUPPORTED"


class ObservationPolarity(str, Enum):
    """What an observation says, independent of how it was collected."""

    POSITIVE = "POSITIVE"
    NEGATIVE = "NEGATIVE"
    INCONCLUSIVE = "INCONCLUSIVE"
    NOT_APPLICABLE = "NOT_APPLICABLE"


class ObservationFreshness(str, Enum):
    """Contract-level freshness; finer expiry reasons live in freshness.py."""

    CURRENT = "CURRENT"
    STALE = "STALE"
    HISTORICAL = "HISTORICAL"
    UNKNOWN = "UNKNOWN"
    NOT_APPLICABLE = "NOT_APPLICABLE"


class Provenance(str, Enum):
    """How an observation came to be, never inferred from a provider name."""

    DIRECT_OBSERVATION = "DIRECT_OBSERVATION"
    PROVIDER_REPORTED = "PROVIDER_REPORTED"
    DERIVED = "DERIVED"
    INFERRED = "INFERRED"
    GENERATED_HYPOTHESIS = "GENERATED_HYPOTHESIS"
    FIXTURE = "FIXTURE"
    SYNTHETIC_DISPLAY = "SYNTHETIC_DISPLAY"
    LEGACY_UNKNOWN = "LEGACY_UNKNOWN"


class EntityScope(str, Enum):
    """The exact entity an observation is about, not merely its domain field."""

    DOMAIN = "DOMAIN"
    REGISTRABLE_DOMAIN = "REGISTRABLE_DOMAIN"
    URL = "URL"
    HOST = "HOST"
    IP_ADDRESS = "IP_ADDRESS"
    UNKNOWN = "UNKNOWN"


class NegativeKind(str, Enum):
    """Authoritative negatives are distinct and scoped; absence is not safety."""

    NXDOMAIN = "NXDOMAIN"
    NODATA = "NODATA"
    REGISTRY_NO_RECORD = "REGISTRY_NO_RECORD"
    REPUTATION_NO_MATCH = "REPUTATION_NO_MATCH"


class FailureReason(str, Enum):
    """Machine-readable reason codes for non-observations."""

    TIMEOUT = "TIMEOUT"
    SERVFAIL = "SERVFAIL"
    REFUSED = "REFUSED"
    HTTP_401 = "HTTP_401"
    HTTP_403 = "HTTP_403"
    HTTP_429 = "HTTP_429"
    HTTP_5XX = "HTTP_5XX"
    MALFORMED = "MALFORMED"
    UNSUPPORTED_TLD = "UNSUPPORTED_TLD"
    MISSING_KEY = "MISSING_KEY"
    DISABLED_PROVIDER = "DISABLED_PROVIDER"
    BUDGET_EXHAUSTED = "BUDGET_EXHAUSTED"
    POLICY_BLOCK = "POLICY_BLOCK"
    PRIVATE_DESTINATION = "PRIVATE_DESTINATION"
    CANCELLED = "CANCELLED"
    UNKNOWN = "UNKNOWN"


# Transformation identifiers for derived values. Each derivation must retain
# its input references, version, timestamp and input scope (see provenance.py).
DERIVATION_TRANSFORMS: dict[str, str] = {
    "DOMAIN_AGE": "domain-age",
    "SIMILARITY": "similarity",
    "SPF_DMARC": "spf-dmarc-interpretation",
    "INFRA_INTERPRETATION": "infra-interpretation",
    "FRESHNESS": "freshness",
    "CLUSTER_EDGE": "cluster-edge",
    "VISUAL_SCREENSHOT_HASH": "visual-screenshot-hash",
    "VISUAL_PERCEPTUAL_HASH": "visual-perceptual-hash",
    "VISUAL_LOGO": "visual-logo-dhash",
    "VISUAL_FAVICON": "visual-favicon-sha256",
    "VISUAL_OCR": "visual-injectable-ocr",
    "VISUAL_DOM": "visual-dom-signature",
    "VISUAL_BEHAVIORAL": "visual-static-behavioural-semantics",
}


def _map_status_to_outcome(status: CollectionStatus) -> CollectionOutcome:
    """Map a legacy CollectionStatus without inventing success or negativity."""
    return {
        CollectionStatus.OBSERVED: CollectionOutcome.SUCCESS_WITH_VALUE,
        CollectionStatus.CACHE_HIT: CollectionOutcome.SUCCESS_WITH_VALUE,
        CollectionStatus.NO_RECORD: CollectionOutcome.SUCCESS_WITHOUT_VALUE,
        CollectionStatus.TIMEOUT: CollectionOutcome.FAILED,
        CollectionStatus.ERROR: CollectionOutcome.FAILED,
        CollectionStatus.RATE_LIMITED: CollectionOutcome.FAILED,
        CollectionStatus.BUDGET_EXHAUSTED: CollectionOutcome.FAILED,
        CollectionStatus.NOT_COLLECTED: CollectionOutcome.NOT_ATTEMPTED,
    }.get(status, CollectionOutcome.NOT_ATTEMPTED)


def _map_polarity_to_contract(polarity: EvidencePolarity) -> ObservationPolarity:
    if polarity is EvidencePolarity.POSITIVE:
        return ObservationPolarity.POSITIVE
    if polarity is EvidencePolarity.NEGATIVE:
        return ObservationPolarity.NEGATIVE
    if polarity is EvidencePolarity.GENERATED_ONLY:
        return ObservationPolarity.NOT_APPLICABLE
    return ObservationPolarity.INCONCLUSIVE


def _map_freshness_to_contract(value: str) -> ObservationFreshness:
    """Reduce a freshness string to the four public states plus not-applicable."""
    try:
        state = ObservationFreshness(value)
        return state
    except ValueError:
        pass
    if value == "EXPIRED":
        return ObservationFreshness.STALE
    return ObservationFreshness.UNKNOWN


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

    # DIE-03 contract dimensions. All are additive with conservative defaults
    # so legacy callers keep working; unknown lineage stays LEGACY_UNKNOWN.
    collection_outcome: CollectionOutcome = CollectionOutcome.NOT_ATTEMPTED
    evidence_polarity: ObservationPolarity = ObservationPolarity.INCONCLUSIVE
    observation_freshness: ObservationFreshness = ObservationFreshness.UNKNOWN
    provenance: Provenance = Provenance.LEGACY_UNKNOWN
    entity_scope: EntityScope = EntityScope.UNKNOWN
    scope_key: str | None = None
    tenant_id: str | None = None
    provider_record_id: str | None = None
    available_at: str | None = None
    transform_id: str | None = None
    transformation_version: str | None = None
    derived_at: str | None = None
    derived_from: tuple[str, ...] = ()
    input_scope: tuple[str, ...] = ()
    negative_kind: NegativeKind | None = None
    reason_code: str | None = None
    # Freshness alone cannot grant current-observation credit: a historical
    # certificate, a stale report or a failed lookup never grants it.
    current_observation_credit: bool = False
    # DIE-07C: downstream lineage travels with the observation itself. Optional
    # with empty defaults so every legacy caller and payload stays valid; a
    # missing licence is never inferred from a provider name.
    license_ref: str | None = None
    attribution: str | None = None
    data_use_restrictions: tuple[str, ...] = ()
    # DIE-08: lineage of visual observations. All methods derived from one
    # screenshot share an observation_source_group so correlation can never
    # count them as independent corroboration.
    observation_source_group: str | None = None
    correlated_with: tuple[str, ...] = ()
    comparison_parameters: dict[str, Any] = field(default_factory=dict)
    algorithm_version: str | None = None
    reference_version: str | None = None
    uncertainty: tuple[str, ...] = ()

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
            "collection_outcome": self.collection_outcome.value,
            "evidence_polarity": self.evidence_polarity.value,
            "observation_freshness": self.observation_freshness.value,
            "provenance": self.provenance.value,
            "entity_scope": self.entity_scope.value,
            "scope_key": self.scope_key,
            "tenant_id": self.tenant_id,
            "provider_record_id": self.provider_record_id,
            "available_at": self.available_at,
            "transform_id": self.transform_id,
            "transformation_version": self.transformation_version,
            "derived_at": self.derived_at,
            "derived_from": list(self.derived_from),
            "input_scope": list(self.input_scope),
            "negative_kind": self.negative_kind.value if self.negative_kind else None,
            "reason_code": self.reason_code,
            "current_observation_credit": self.current_observation_credit,
            "license_ref": self.license_ref,
            "attribution": self.attribution,
            "data_use_restrictions": list(self.data_use_restrictions),
            "observation_source_group": self.observation_source_group,
            "correlated_with": list(self.correlated_with),
            "comparison_parameters": dict(self.comparison_parameters),
            "algorithm_version": self.algorithm_version,
            "reference_version": self.reference_version,
            "uncertainty": list(self.uncertainty),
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
    collection_outcome: CollectionOutcome | None = None,
    evidence_polarity: ObservationPolarity | None = None,
    observation_freshness: ObservationFreshness | None = None,
    provenance: Provenance = Provenance.LEGACY_UNKNOWN,
    entity_scope: EntityScope = EntityScope.DOMAIN,
    scope_key: str | None = None,
    tenant_id: str | None = None,
    provider_record_id: str | None = None,
    available_at: str | None = None,
    transform_id: str | None = None,
    transformation_version: str | None = None,
    derived_at: str | None = None,
    derived_from: tuple[str, ...] = (),
    input_scope: tuple[str, ...] = (),
    negative_kind: NegativeKind | None = None,
    reason_code: str | None = None,
    from_cache: bool = False,
    current_observation_credit: bool | None = None,
    license_ref: str | None = None,
    attribution: str | None = None,
    data_use_restrictions: tuple[str, ...] = (),
    observation_source_group: str | None = None,
    correlated_with: tuple[str, ...] = (),
    comparison_parameters: dict[str, Any] | None = None,
    algorithm_version: str | None = None,
    reference_version: str | None = None,
    uncertainty: tuple[str, ...] = (),
) -> EvidenceObservation:
    """Build an observation; omitted DIE-03 dimensions use safe legacy defaults."""
    fingerprint = compute_fingerprint(
        domain, evidence_type, upstream_source, value, observation_identity
    )
    observation_id = hashlib.sha256(
        (fingerprint + "|" + (collected_at or "unknown")).encode("utf-8")
    ).hexdigest()[:32]
    resolved_outcome = (
        collection_outcome if collection_outcome is not None
        else _map_status_to_outcome(status)
    )
    resolved_polarity = (
        evidence_polarity if evidence_polarity is not None
        else _map_polarity_to_contract(polarity)
    )
    resolved_freshness = (
        observation_freshness if observation_freshness is not None
        else _map_freshness_to_contract(freshness)
    )
    # A failed, unavailable, blocked or unsupported collection act can never
    # assert existence — even if a caller supplies a contradictory polarity.
    failed_outcome = resolved_outcome in {
        CollectionOutcome.FAILED, CollectionOutcome.UNAVAILABLE,
        CollectionOutcome.NOT_ATTEMPTED, CollectionOutcome.POLICY_BLOCKED,
        CollectionOutcome.UNSUPPORTED,
    }
    if failed_outcome:
        if resolved_polarity in {
            ObservationPolarity.POSITIVE, ObservationPolarity.NEGATIVE
        }:
            resolved_polarity = ObservationPolarity.INCONCLUSIVE
        negative_kind = None
    if current_observation_credit is not None:
        credit = bool(current_observation_credit) and not failed_outcome
    elif failed_outcome:
        credit = False
    else:
        credit = (
            resolved_freshness is ObservationFreshness.CURRENT
            and resolved_outcome is CollectionOutcome.SUCCESS_WITH_VALUE
            and resolved_polarity is ObservationPolarity.POSITIVE
            and evidence_type is not EvidenceType.CERTIFICATE_OBSERVATION
            and negative_kind is None
            and provenance in {Provenance.DIRECT_OBSERVATION, Provenance.PROVIDER_REPORTED}
        )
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
        collection_outcome=resolved_outcome,
        evidence_polarity=resolved_polarity,
        observation_freshness=resolved_freshness,
        provenance=provenance,
        entity_scope=entity_scope,
        scope_key=scope_key,
        tenant_id=tenant_id,
        provider_record_id=provider_record_id,
        available_at=available_at,
        transform_id=transform_id,
        transformation_version=transformation_version,
        derived_at=derived_at,
        derived_from=derived_from,
        input_scope=input_scope,
        negative_kind=negative_kind,
        # A cache hit records how data was obtained; it never refreshes age.
        reason_code=reason_code or ("CACHE_HIT" if from_cache else None),
        current_observation_credit=credit,
        license_ref=license_ref,
        attribution=attribution,
        data_use_restrictions=tuple(data_use_restrictions),
        observation_source_group=observation_source_group,
        correlated_with=tuple(correlated_with),
        comparison_parameters=dict(comparison_parameters or {}),
        algorithm_version=algorithm_version,
        reference_version=reference_version,
        uncertainty=tuple(uncertainty),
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
    conflicts: tuple["ConflictRecord", ...] = ()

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
            "conflicts": [record.to_dict() for record in self.conflicts],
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
    from .provenance import are_independent

    ordered = sorted(
        observations,
        key=lambda obs: (
            obs.domain, obs.dimension.value, obs.evidence_type.value,
            obs.fingerprint, obs.provider_id, obs.collected_at or "",
        ),
    )
    unique: dict[tuple[str, ...], EvidenceObservation] = {}
    duplicates = 0
    fingerprint_providers: dict[str, set[str]] = {}
    upstream_sources: dict[str, set[EvidenceType]] = {}
    source_groups: dict[str, set[str]] = {}
    for obs in ordered:
        fingerprint_providers.setdefault(obs.fingerprint, set()).add(obs.provider_id)
        upstream_sources.setdefault(
            obs.upstream_source.strip().lower(), set()
        ).add(obs.evidence_type)
        if obs.observation_source_group:
            source_groups.setdefault(obs.observation_source_group, set()).add(
                obs.observation_id
            )
        # Content identity alone cannot collapse a genuinely new, time-separated
        # observation. Time, tenant and scope are part of the replay key so an
        # exact replay collapses while a later observation stays distinct.
        replay_key = (
            obs.fingerprint, obs.observed_at or "", obs.collected_at or "",
            obs.provider_record_id or "", obs.tenant_id or "", obs.scope_key or "",
        )
        if replay_key in unique:
            duplicates += 1
            continue
        unique[replay_key] = obs

    # PIC-07: independence requires same scope (are_independent checks it
    # first), so bucket candidates by normalized scope once instead of
    # scanning every observation (with IDNA normalization) per pair.
    from .provenance import normalize_scope_key

    _scope_buckets: dict[tuple[Any, Any, str], list[EvidenceObservation]] = {}
    for _candidate in unique.values():
        _bucket_key = (_candidate.tenant_id, _candidate.entity_scope,
                       normalize_scope_key(_candidate.entity_scope,
                                           _candidate.scope_key,
                                           fallback_domain=_candidate.domain))
        _scope_buckets.setdefault(_bucket_key, []).append(_candidate)

    normalized: list[EvidenceObservation] = []
    for obs in unique.values():
        providers = fingerprint_providers.get(obs.fingerprint, set())
        shared_group = (
            obs.observation_source_group is not None
            and len(source_groups.get(obs.observation_source_group, set())) > 1
        )
        if shared_group or len(providers) > 1:
            # Methods derived from the same screenshot (hash, DOM signature,
            # OCR, logo, favicon) share one collection act. Never count them
            # as independent corroboration, regardless of method names.
            independence = SourceIndependence.SHARED_UPSTREAM
        elif len(upstream_sources.get(obs.upstream_source.strip().lower(), set())) > 1:
            independence = SourceIndependence.SHARED_UPSTREAM
        else:
            # Independent corroboration requires a different dimension from a
            # different upstream. Same-dimension results with unknown lineage
            # stay UNKNOWN rather than being counted as confirmations.
            _bucket = _scope_buckets.get(
                (obs.tenant_id, obs.entity_scope,
                 normalize_scope_key(obs.entity_scope, obs.scope_key,
                                     fallback_domain=obs.domain)), ())
            independent = any(
                other.observation_id != obs.observation_id
                and other.dimension is not obs.dimension
                and other.upstream_source.strip().lower()
                != obs.upstream_source.strip().lower()
                and are_independent(obs, other)
                for other in _bucket
            )
            independence = (
                SourceIndependence.INDEPENDENT
                if independent
                else SourceIndependence.UNKNOWN
            )
        normalized.append(replace(obs, independence=independence))

    from .conflicts import analyze_conflicts

    conflict_analysis = analyze_conflicts(normalized)
    contradictions = [
        EvidencePair(
            left=record.left, right=record.right, kind=record.kind,
            dimension=record.dimension, reason=record.reason,
        )
        for record in conflict_analysis.contradictions
    ]
    temporal = [
        EvidencePair(
            left=record.left, right=record.right, kind=record.kind,
            dimension=record.dimension, reason=record.reason,
        )
        for record in conflict_analysis.temporal_evolutions
    ]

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
        conflicts=conflict_analysis.all_records,
    )
