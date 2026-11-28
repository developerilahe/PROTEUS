"""Evidence provenance, identities and provider-outcome mapping (DIE-03).

Pure functions only: no network I/O, no provider activation and no scoring.
They let callers record what a provider actually returned without turning a
failure, a missing record or a generated value into positive evidence.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, replace
from ipaddress import ip_address
from typing import Any, Iterable
from urllib.parse import urlsplit

from core.enrichment.models import LookupStatus
from core.normalize import to_ascii
from core.verification import EvidencePolarity

from .evidence import (
    DERIVATION_TRANSFORMS,
    CollectionOutcome,
    CollectionStatus,
    EntityScope,
    EvidenceObservation,
    EvidenceType,
    FailureReason,
    NegativeKind,
    ObservationFreshness,
    ObservationPolarity,
    Provenance,
    make_observation,
)


@dataclass(frozen=True)
class EvidenceIdentity:
    """Five deliberately different kinds of identity."""

    evidence_id: str
    entity_id: str
    provider_record_id: str | None
    attempt_id: str
    content_fingerprint: str
    derived_id: str | None = None


@dataclass(frozen=True)
class ProviderOutcome:
    """The safe meaning of a provider outcome before it becomes an observation."""

    collection_outcome: CollectionOutcome
    evidence_polarity: ObservationPolarity
    negative_kind: NegativeKind | None = None
    reason_code: str | None = None
    value_allowed: bool = False
    safe_verdict: bool = False
    risk_contribution: bool = False

    @property
    def is_failure(self) -> bool:
        return self.collection_outcome in {
            CollectionOutcome.FAILED,
            CollectionOutcome.UNAVAILABLE,
            CollectionOutcome.NOT_ATTEMPTED,
            CollectionOutcome.POLICY_BLOCKED,
            CollectionOutcome.UNSUPPORTED,
        }


@dataclass(frozen=True)
class DerivedLineage:
    source_ids: tuple[str, ...]
    transform_id: str | None
    transformation_version: str | None
    derived_at: str | None
    input_scope: tuple[str, ...]

    @property
    def is_complete(self) -> bool:
        return bool(
            self.source_ids
            and self.transform_id
            and self.transformation_version
            and self.derived_at
            and self.input_scope
        )


def _digest(*parts: str) -> str:
    return hashlib.sha256("\x1f".join(parts).encode("utf-8")).hexdigest()[:32]


def _status_value(status: Any) -> str:
    return str(status.value if hasattr(status, "value") else status or "").lower()


def normalize_scope_key(
    scope: EntityScope,
    key: str | None,
    *,
    fallback_domain: str | None = None,
) -> str:
    """Normalize an entity key without discarding URL or tenant distinctions."""
    value = key if key is not None else (fallback_domain or "")
    value = value.strip()
    if scope is EntityScope.URL and value:
        try:
            parts = urlsplit(value)
            host = to_ascii(parts.hostname or "").lower().rstrip(".")
            netloc = host
            if parts.port:
                netloc = f"{host}:{parts.port}"
            path = parts.path or "/"
            return f"{parts.scheme.lower()}://{netloc}{path}{('?' + parts.query) if parts.query else ''}"
        except ValueError:
            return value.lower()
    if scope in {EntityScope.DOMAIN, EntityScope.REGISTRABLE_DOMAIN}:
        return to_ascii(value).lower().rstrip(".")
    return value.lower()


def entity_identity(
    *,
    scope: EntityScope,
    key: str | None,
    tenant_id: str | None,
    fallback_domain: str | None = None,
) -> str:
    """Identity of the entity an observation is about (never the evidence)."""
    return _digest(
        "entity",
        tenant_id or "",
        scope.value,
        normalize_scope_key(scope, key, fallback_domain=fallback_domain),
    )


def content_fingerprint(observation: EvidenceObservation) -> str:
    """Fingerprint of the evidence content; excludes source, time and tenant."""
    return _digest(
        "content",
        observation.evidence_type.value,
        observation.entity_scope.value,
        normalize_scope_key(
            observation.entity_scope, observation.scope_key,
            fallback_domain=observation.domain,
        ),
        (observation.value or "").strip().lower(),
    )


def attempt_identity(observation: EvidenceObservation) -> str:
    """Identity of the collection attempt, distinct from the evidence itself."""
    return _digest(
        "attempt",
        observation.provider_id,
        observation.request_id or "",
        observation.collected_at or "",
        observation.collection_outcome.value,
        observation.provider_record_id or "",
    )


def derived_evidence_id(
    source_ids: Iterable[str],
    *,
    transform_id: str,
    transformation_version: str,
    derived_at: str,
    input_scope: Iterable[str],
) -> str:
    """Stable identity of a derived value, pinned to its inputs and transform."""
    return _digest(
        "derived",
        transform_id,
        transformation_version,
        derived_at,
        "|".join(sorted(source_ids)),
        "|".join(sorted(input_scope)),
    )


def evidence_identity(observation: EvidenceObservation) -> EvidenceIdentity:
    content = content_fingerprint(observation)
    entity = entity_identity(
        scope=observation.entity_scope, key=observation.scope_key,
        tenant_id=observation.tenant_id, fallback_domain=observation.domain,
    )
    derived = (
        derived_evidence_id(
            observation.derived_from,
            transform_id=observation.transform_id or "",
            transformation_version=observation.transformation_version or "",
            derived_at=observation.derived_at or "",
            input_scope=observation.input_scope,
        )
        if observation.provenance is Provenance.DERIVED else None
    )
    return EvidenceIdentity(
        evidence_id=derived or observation.fingerprint or content,
        entity_id=entity,
        provider_record_id=observation.provider_record_id,
        attempt_id=attempt_identity(observation),
        content_fingerprint=content,
        derived_id=derived,
    )


def same_scope(left: EvidenceObservation, right: EvidenceObservation) -> bool:
    if left.tenant_id != right.tenant_id:
        return False
    if left.entity_scope is not right.entity_scope:
        return False
    return normalize_scope_key(
        left.entity_scope, left.scope_key, fallback_domain=left.domain
    ) == normalize_scope_key(
        right.entity_scope, right.scope_key, fallback_domain=right.domain
    )


def scope_matches(
    observation: EvidenceObservation,
    *,
    scope: EntityScope,
    key: str | None = None,
    tenant_id: str | None = None,
) -> bool:
    """A URL-scoped observation is not domain-wide evidence for another entity."""
    if observation.tenant_id != tenant_id:
        return False
    if observation.entity_scope is not scope:
        return False
    return normalize_scope_key(
        observation.entity_scope, observation.scope_key,
        fallback_domain=observation.domain,
    ) == normalize_scope_key(scope, key, fallback_domain=observation.domain)


def is_duplicate_replay(
    left: EvidenceObservation, right: EvidenceObservation
) -> bool:
    """True when the same upstream record is presented more than once."""
    return (
        same_scope(left, right)
        and content_fingerprint(left) == content_fingerprint(right)
        and left.observed_at == right.observed_at
        and (left.provider_record_id or "") == (right.provider_record_id or "")
        and left.upstream_source.strip().lower()
        == right.upstream_source.strip().lower()
    )


_NON_CORROBORATING_PROVENANCE = {
    Provenance.DERIVED,
    Provenance.INFERRED,
    Provenance.GENERATED_HYPOTHESIS,
    Provenance.FIXTURE,
    Provenance.SYNTHETIC_DISPLAY,
    # LEGACY_UNKNOWN is retained for backward compatibility; it is flagged as
    # legacy but is not silently upgraded to a direct observation.
}


def are_independent(
    left: EvidenceObservation, right: EvidenceObservation
) -> bool:
    """Conservative independence: a different provider name is not sufficient."""
    if left.observation_id == right.observation_id:
        return False
    if not same_scope(left, right):
        return False
    if left.fingerprint == right.fingerprint:
        return False
    if content_fingerprint(left) == content_fingerprint(right):
        return False
    if left.provider_record_id and left.provider_record_id == right.provider_record_id:
        return False
    if attempt_identity(left) == attempt_identity(right):
        return False
    if is_duplicate_replay(left, right):
        return False
    if (
        left.provenance in _NON_CORROBORATING_PROVENANCE
        or right.provenance in _NON_CORROBORATING_PROVENANCE
    ):
        return False
    if set(left.derived_from) & set(right.derived_from):
        return False
    if left.upstream_source.strip().lower() == right.upstream_source.strip().lower():
        return False
    if left.provider_id == right.provider_id and left.request_id == right.request_id:
        return False
    return True


def usable_evidence(observation: EvidenceObservation) -> bool:
    """Failed, missing, blocked, generated and synthetic records are not evidence."""
    if observation.collection_outcome in {
        CollectionOutcome.FAILED,
        CollectionOutcome.UNAVAILABLE,
        CollectionOutcome.NOT_ATTEMPTED,
        CollectionOutcome.POLICY_BLOCKED,
        CollectionOutcome.UNSUPPORTED,
    }:
        return False
    if observation.provenance in {
        Provenance.GENERATED_HYPOTHESIS,
        Provenance.SYNTHETIC_DISPLAY,
    }:
        return False
    if observation.evidence_polarity is ObservationPolarity.NOT_APPLICABLE:
        return False
    if observation.reason_code in {"TIMEOUT", "SERVFAIL", "REFUSED", "POLICY_BLOCK"}:
        return False
    return True


def authoritative_negative(observation: EvidenceObservation) -> bool:
    """An explicit, scoped negative — never a failure or a safety verdict."""
    return (
        usable_evidence(observation)
        and observation.evidence_polarity is ObservationPolarity.NEGATIVE
        and observation.negative_kind is not None
        and observation.collection_outcome is CollectionOutcome.SUCCESS_WITHOUT_VALUE
    )


def lineage(observation: EvidenceObservation) -> DerivedLineage:
    return DerivedLineage(
        source_ids=tuple(observation.derived_from),
        transform_id=observation.transform_id,
        transformation_version=observation.transformation_version,
        derived_at=observation.derived_at,
        input_scope=tuple(observation.input_scope),
    )


def make_derived_observation(
    *,
    sources: Iterable[EvidenceObservation],
    transform_id: str,
    transformation_version: str,
    derived_at: str,
    input_scope: Iterable[str],
    value: str,
    evidence_type: EvidenceType | None = None,
    polarity: ObservationPolarity = ObservationPolarity.INCONCLUSIVE,
    domain: str | None = None,
    tenant_id: str | None = None,
) -> EvidenceObservation:
    """Create a derived value that always retains its full input lineage."""
    source_list = tuple(sources)
    source_ids = tuple(item.observation_id for item in source_list)
    scopes = tuple(input_scope)
    canonical_transform = DERIVATION_TRANSFORMS.get(transform_id, transform_id)
    if not source_ids or not scopes or not derived_at or not transformation_version:
        raise ValueError("derived evidence requires sources, scope, version and time")
    derived_id = derived_evidence_id(
        source_ids,
        transform_id=canonical_transform,
        transformation_version=transformation_version,
        derived_at=derived_at,
        input_scope=scopes,
    )
    first = source_list[0]
    legacy_polarity = {
        ObservationPolarity.POSITIVE: "POSITIVE",
        ObservationPolarity.NEGATIVE: "NEGATIVE",
    }
    observation = make_observation(
        domain=domain or first.domain,
        evidence_type=evidence_type or first.evidence_type,
        dimension=first.dimension,
        provider_id="derived",
        upstream_source=f"derived:{canonical_transform}",
        observed_at=None,
        collected_at=derived_at,
        polarity=EvidencePolarity(
            legacy_polarity.get(polarity, "INCONCLUSIVE")
        ),
        value=value,
        status=CollectionStatus.OBSERVED,
        freshness="NOT_APPLICABLE",
        collection_outcome=CollectionOutcome.SUCCESS_WITH_VALUE,
        evidence_polarity=polarity,
        observation_freshness=ObservationFreshness.NOT_APPLICABLE,
        provenance=Provenance.DERIVED,
        entity_scope=first.entity_scope,
        scope_key=first.scope_key,
        tenant_id=first.tenant_id if tenant_id is None else tenant_id,
        transform_id=canonical_transform,
        transformation_version=transformation_version,
        derived_at=derived_at,
        derived_from=source_ids,
        input_scope=scopes,
        current_observation_credit=False,
    )
    return replace(observation, observation_id=derived_id)


def reason_from_detail(detail: str | None) -> FailureReason:
    text = (detail or "").lower()
    checks: tuple[tuple[str, FailureReason], ...] = (
        ("servfail", FailureReason.SERVFAIL),
        ("refused", FailureReason.REFUSED),
        ("timeout", FailureReason.TIMEOUT),
        ("timed out", FailureReason.TIMEOUT),
        ("429", FailureReason.HTTP_429),
        ("rate limit", FailureReason.HTTP_429),
        ("401", FailureReason.HTTP_401),
        ("403", FailureReason.HTTP_403),
        ("unauthorized", FailureReason.HTTP_401),
        ("forbidden", FailureReason.HTTP_403),
        ("malformed", FailureReason.MALFORMED),
        ("invalid", FailureReason.MALFORMED),
        ("unsupported tld", FailureReason.UNSUPPORTED_TLD),
        ("missing key", FailureReason.MISSING_KEY),
        ("no api key", FailureReason.MISSING_KEY),
        ("no credentials", FailureReason.MISSING_KEY),
        ("authentication failed", FailureReason.MISSING_KEY),
        ("disabled", FailureReason.DISABLED_PROVIDER),
        ("not configured", FailureReason.DISABLED_PROVIDER),
        ("budget", FailureReason.BUDGET_EXHAUSTED),
        ("policy", FailureReason.POLICY_BLOCK),
        ("ssrf", FailureReason.POLICY_BLOCK),
        ("blocked", FailureReason.POLICY_BLOCK),
        ("cancel", FailureReason.CANCELLED),
    )
    for needle, reason in checks:
        if needle in text:
            return reason
    if any(str(code) in text for code in (500, 502, 503, 504)):
        return FailureReason.HTTP_5XX
    return FailureReason.UNKNOWN


def reason_from_http_status(status: int | None, detail: str | None = None) -> FailureReason:
    if status == 401:
        return FailureReason.HTTP_401
    if status == 403:
        return FailureReason.HTTP_403
    if status == 429:
        return FailureReason.HTTP_429
    if status is not None and 500 <= status < 600:
        return FailureReason.HTTP_5XX
    return reason_from_detail(detail)


def map_failure(
    reason: FailureReason | str,
    *,
    http_status: int | None = None,
    detail: str | None = None,
) -> ProviderOutcome:
    """Failures are inconclusive collection outcomes, never negative evidence."""
    resolved = FailureReason(reason) if isinstance(reason, FailureReason) else (
        reason_from_http_status(http_status, detail)
        if reason in {"", "UNKNOWN"} else FailureReason(str(reason))
    )
    if resolved in {
        FailureReason.POLICY_BLOCK,
        FailureReason.PRIVATE_DESTINATION,
        FailureReason.HTTP_401,
        FailureReason.HTTP_403,
    }:
        outcome = CollectionOutcome.POLICY_BLOCKED
    elif resolved is FailureReason.UNSUPPORTED_TLD:
        outcome = CollectionOutcome.UNSUPPORTED
    elif resolved in {FailureReason.MISSING_KEY, FailureReason.DISABLED_PROVIDER}:
        outcome = CollectionOutcome.UNAVAILABLE
    else:
        outcome = CollectionOutcome.FAILED
    return ProviderOutcome(
        collection_outcome=outcome,
        evidence_polarity=ObservationPolarity.INCONCLUSIVE,
        negative_kind=None,
        reason_code=resolved.value,
        value_allowed=False,
        safe_verdict=False,
        risk_contribution=False,
    )


def negative_kind_for(
    evidence_type: EvidenceType | None, detail: str | None = None
) -> NegativeKind | None:
    if evidence_type in {
        EvidenceType.DNS_A, EvidenceType.DNS_AAAA,
        EvidenceType.DNS_MX, EvidenceType.DNS_NS,
        EvidenceType.IP_INFRASTRUCTURE,
    }:
        return (
            NegativeKind.NXDOMAIN
            if "nxdomain" in (detail or "").lower()
            else NegativeKind.NODATA
        )
    if evidence_type is EvidenceType.RDAP_REGISTRATION:
        return NegativeKind.REGISTRY_NO_RECORD
    if evidence_type is EvidenceType.THREAT_REPORT:
        return NegativeKind.REPUTATION_NO_MATCH
    return None


def map_lookup_result(
    result: Any,
    *,
    evidence_type: EvidenceType | None = None,
    policy_block: bool = False,
) -> ProviderOutcome:
    """Map an existing LookupResult into contract semantics without a provider call."""
    status = _status_value(getattr(result, "status", None))
    detail = getattr(result, "detail", None)
    if policy_block:
        return map_failure(FailureReason.POLICY_BLOCK)
    if status == _status_value(LookupStatus.FOUND):
        return ProviderOutcome(
            CollectionOutcome.SUCCESS_WITH_VALUE,
            ObservationPolarity.POSITIVE, value_allowed=True,
        )
    if status == _status_value(LookupStatus.NO_RECORDS):
        return ProviderOutcome(
            CollectionOutcome.SUCCESS_WITHOUT_VALUE,
            ObservationPolarity.NEGATIVE,
            negative_kind=negative_kind_for(evidence_type, detail),
        )
    if status == _status_value(LookupStatus.NOT_COLLECTED):
        return ProviderOutcome(
            CollectionOutcome.NOT_ATTEMPTED,
            ObservationPolarity.INCONCLUSIVE,
            reason_code="NOT_COLLECTED",
        )
    reason = reason_from_http_status(
        getattr(result, "http_status", None), detail
    )
    return map_failure(
        reason, http_status=getattr(result, "http_status", None), detail=detail
    )


def map_inspection_item(item: Any) -> ProviderOutcome:
    """Map an inspection EvidenceItem; 'not found' is scoped NODATA, not failure."""
    status = _status_value(getattr(item, "status", None))
    if status == "observed":
        return ProviderOutcome(
            CollectionOutcome.SUCCESS_WITH_VALUE,
            ObservationPolarity.POSITIVE, value_allowed=True,
        )
    if status == "not_found":
        return ProviderOutcome(
            CollectionOutcome.SUCCESS_WITHOUT_VALUE,
            ObservationPolarity.NEGATIVE,
            negative_kind=NegativeKind.NODATA,
        )
    if status == "unavailable":
        return map_failure(FailureReason.UNKNOWN, detail="unavailable")
    if status == "failed":
        return map_failure(FailureReason.UNKNOWN, detail=getattr(item, "error", None))
    return ProviderOutcome(
        CollectionOutcome.NOT_ATTEMPTED, ObservationPolarity.INCONCLUSIVE
    )


def policy_decision_for_destination(url: str) -> ProviderOutcome | None:
    """Pure SSRF pre-flight mapping; never resolves or contacts the destination."""
    try:
        parts = urlsplit(url)
        host = (parts.hostname or "").lower().rstrip(".")
    except ValueError:
        return map_failure(FailureReason.POLICY_BLOCK, detail="malformed URL")
    if parts.scheme.lower() not in {"http", "https"}:
        return map_failure(FailureReason.POLICY_BLOCK, detail="unsupported scheme")
    if not host:
        return map_failure(FailureReason.POLICY_BLOCK, detail="missing host")
    if host == "localhost" or host.endswith(".localhost"):
        return map_failure(FailureReason.PRIVATE_DESTINATION, detail="localhost")
    try:
        address = ip_address(host)
    except ValueError:
        return None
    if (
        not address.is_global
        or address.is_loopback
        or address.is_link_local
        or address.is_private
        or address.is_reserved
        or address.is_multicast
    ):
        return map_failure(FailureReason.PRIVATE_DESTINATION, detail=host)
    return None
