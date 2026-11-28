"""Collect registration and reverse DNS for a public IP address.

The collection half of this module only contacts a provider for addresses that
``core.identity.parse_ip_identity`` classifies as permitted public unicast
destinations. The projection half turns collected ``IpInfrastructure`` records
into a collected-only view for the domain scan and the URL inspection path.
No value is inferred: a network handle is never an ASN, a registration country
is never a physical geolocation, and no hosting role, abuse contact, history or
TLS fingerprint is synthesized.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from ipaddress import ip_address
from typing import Any, Iterable

from core.identity import ValidationStatus, parse_ip_identity
from core.intelligence.evidence import (
    CollectionOutcome,
    CollectionStatus,
    EntityScope,
    EvidenceObservation,
    EvidenceType,
    FailureReason,
    ObservationFreshness,
    Provenance,
    VerificationDimension,
    make_observation,
)
from core.intelligence.provenance import map_lookup_result
from core.verification import EvidencePolarity

from .cache import EnrichmentCache
from .dns import lookup_ptr
from .models import IpInfrastructure, LookupResult, LookupStatus, NetworkRegistration
from .rdap import lookup_network_registration

PROJECTION_VERSION = "die-gap-001-v1"
_FIXTURE_MARKERS = ("fixture", "offline")
_LIVE_SOURCE = "LIVE PUBLIC"


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _fixture_source(source: str | None) -> bool:
    return bool(source) and any(marker in source.lower() for marker in _FIXTURE_MARKERS)


def _found(result: LookupResult) -> bool:
    return (
        result.status is LookupStatus.FOUND
        and result.data is not None
        and not _fixture_source(result.source)
    )


def lookup_ip(
    address: str, *, timeout: float = 5.0, cache: EnrichmentCache | None = None
) -> IpInfrastructure:
    """Collect IP registration/PTR evidence, never for a prohibited address."""
    identity = parse_ip_identity(address)
    if identity.validation is not ValidationStatus.VALID or not identity.collection_target_allowed:
        skipped = LookupResult(
            LookupStatus.NOT_COLLECTED, detail="Address is not a permitted public collection target"
        )
        return IpInfrastructure(
            address=identity.canonical_address or str(address),
            registration=skipped,
            ptr=skipped,
        )

    ip = ip_address(identity.canonical_address)
    return IpInfrastructure(
        address=identity.canonical_address,
        registration=lookup_network_registration(ip, timeout=timeout, cache=cache),
        ptr=lookup_ptr(ip, timeout=timeout, cache=cache),
    )


def _observation(
    *,
    address: str,
    result: LookupResult,
    evidence_type: EvidenceType,
    kind: str,
    policy_block: bool,
    collected_at: str,
    fixture: bool = False,
    record_id: str | None = None,
) -> EvidenceObservation:
    """Attach DIE-03 lineage to one collected lookup result (no provider call)."""
    fixture = fixture or _fixture_source(result.source)
    if fixture:
        # A hash-generated fixture value can never satisfy live evidence.
        result = LookupResult(
            LookupStatus.NOT_COLLECTED, detail="Fixture value is not collected evidence"
        )
    outcome = map_lookup_result(result, evidence_type=evidence_type, policy_block=policy_block)
    status = {
        CollectionOutcome.SUCCESS_WITH_VALUE: CollectionStatus.OBSERVED,
        CollectionOutcome.SUCCESS_WITHOUT_VALUE: CollectionStatus.NO_RECORD,
        CollectionOutcome.NOT_ATTEMPTED: CollectionStatus.NOT_COLLECTED,
        CollectionOutcome.POLICY_BLOCKED: CollectionStatus.NOT_COLLECTED,
    }.get(outcome.collection_outcome, CollectionStatus.ERROR)
    detail = (result.detail or "").lower()
    if outcome.collection_outcome is CollectionOutcome.FAILED:
        if "timeout" in detail or "timed out" in detail:
            status = CollectionStatus.TIMEOUT
        elif result.http_status == 429 or "rate" in detail:
            status = CollectionStatus.RATE_LIMITED

    if not _found(result):
        value = result.detail
    elif kind == "registration":
        registration = result.data
        value = getattr(registration, "name", None) or getattr(registration, "handle", None) or "recorded"
    else:
        value = ", ".join(str(item) for item in tuple(result.data)[:4])

    polarity = {
        "POSITIVE": EvidencePolarity.POSITIVE,
        "NEGATIVE": EvidencePolarity.NEGATIVE,
    }.get(outcome.evidence_polarity.value, EvidencePolarity.INCONCLUSIVE)
    provenance = (
        Provenance.FIXTURE if fixture else
        Provenance.PROVIDER_REPORTED if status is CollectionStatus.OBSERVED else
        Provenance.LEGACY_UNKNOWN
    )
    return make_observation(
        domain=address,
        evidence_type=evidence_type,
        dimension=VerificationDimension.DNS,
        provider_id=(result.source or "unknown").split(":")[0],
        upstream_source=result.source or "unknown",
        observed_at=result.checked_at,
        collected_at=collected_at,
        polarity=polarity,
        value=value[:256] if value else None,
        status=status,
        error_class=result.detail if status in {
            CollectionStatus.ERROR, CollectionStatus.TIMEOUT, CollectionStatus.RATE_LIMITED
        } else None,
        observation_identity=result.detail,
        freshness="UNKNOWN",
        collection_outcome=(
            CollectionOutcome.NOT_ATTEMPTED if fixture else outcome.collection_outcome
        ),
        evidence_polarity=outcome.evidence_polarity,
        observation_freshness=ObservationFreshness.UNKNOWN,
        provenance=provenance,
        entity_scope=EntityScope.IP_ADDRESS,
        scope_key=address,
        provider_record_id=record_id if _found(result) else None,
        negative_kind=outcome.negative_kind,
        reason_code=(
            "FIXTURE_VALUE" if fixture else
            FailureReason.PRIVATE_DESTINATION.value if policy_block else
            outcome.reason_code
        ),
        current_observation_credit=False,
    )


@dataclass(frozen=True)
class ProjectedIp:
    """Collected-only infrastructure evidence for one canonical IP address."""

    address: str
    version: int | None
    prohibited: bool
    collection_target_allowed: bool
    registration: LookupResult[NetworkRegistration]
    ptr: LookupResult[tuple[str, ...]]
    observations: tuple[EvidenceObservation, ...]

    @property
    def registration_name(self) -> str | None:
        return getattr(self.registration.data, "name", None) if _found(self.registration) else None

    @property
    def registration_handle(self) -> str | None:
        return getattr(self.registration.data, "handle", None) if _found(self.registration) else None

    @property
    def registration_range(self) -> str | None:
        if not _found(self.registration):
            return None
        data = self.registration.data
        start, end = getattr(data, "start_address", None), getattr(data, "end_address", None)
        return f"{start} - {end}" if start and end else None

    @property
    def country_code(self) -> str | None:
        return getattr(self.registration.data, "country_code", None) if _found(self.registration) else None

    @property
    def ptr_names(self) -> tuple[str, ...]:
        return tuple(self.ptr.data) if _found(self.ptr) else ()

    @property
    def primary_ptr(self) -> str | None:
        """Deterministic single-value selection; all names stay in ``ptr_names``."""
        names = self.ptr_names
        return sorted(names)[0] if names else None

    @property
    def provider_source(self) -> str | None:
        for result in (self.registration, self.ptr):
            if _found(result):
                return result.source
        return None

    @property
    def observed_at(self) -> str | None:
        for result in (self.registration, self.ptr):
            if _found(result):
                return result.checked_at
        return None

    @property
    def collected_at(self) -> str | None:
        return self.observations[0].collected_at if self.observations else None

    @property
    def evidence_ids(self) -> tuple[str, ...]:
        return tuple(item.observation_id for item in self.observations)

    @property
    def registration_outcome(self) -> CollectionOutcome:
        return self.observations[0].collection_outcome

    @property
    def ptr_outcome(self) -> CollectionOutcome:
        return self.observations[1].collection_outcome


@dataclass(frozen=True)
class InfrastructureProjection:
    """Collected-only view shared by the resolver and the URL evaluator."""

    addresses: tuple[ProjectedIp, ...]
    primary: ProjectedIp | None
    asn: str | None
    asn_org: str | None
    country_code: str | None
    netblock: str | None
    rdns: str | None
    observations: tuple[EvidenceObservation, ...]
    projection_version: str = PROJECTION_VERSION

    @property
    def evidence_ids(self) -> tuple[str, ...]:
        return tuple(item.observation_id for item in self.observations)


def _primary_key(item: ProjectedIp) -> tuple[int, int]:
    return (item.version or 9, int(ip_address(item.address)))


def project_infrastructure(
    records: Iterable[IpInfrastructure] | None,
    *,
    facts: Any | None = None,
    collected_at: str | None = None,
) -> InfrastructureProjection:
    """Project genuinely collected IP registration/PTR evidence.

    ``facts`` is an optional *legacy live* DnsFacts fallback for callers that
    were handed facts without the corresponding enrichment. Fixture-origin
    facts are ignored. Every projected scalar comes from a collected value;
    unsupported fields (``asn``, hosting role, abuse contact, history, TLS
    fingerprint) are left unavailable.
    """
    collected = collected_at or _now()
    legacy = facts if getattr(facts, "source", None) == _LIVE_SOURCE else None
    projected: list[ProjectedIp] = []
    for record in records or ():
        identity = parse_ip_identity(record.address)
        if identity.validation is not ValidationStatus.VALID:
            continue
        address = identity.canonical_address or record.address
        registration, ptr = record.registration, record.ptr
        fixture_row = _fixture_source(registration.source) or _fixture_source(ptr.source)
        if fixture_row:
            # Containment: a hash-generated fixture row cannot be split into a
            # "collected" half. Both lookups become non-evidence.
            skipped = LookupResult(LookupStatus.NOT_COLLECTED, detail="Fixture value is not collected evidence")
            registration, ptr = skipped, skipped
        data = registration.data if _found(registration) else None
        handle = getattr(data, "handle", None) if data is not None else None
        observations = (
            _observation(
                address=address, result=registration,
                evidence_type=EvidenceType.IP_INFRASTRUCTURE, kind="registration",
                policy_block=identity.prohibited, collected_at=collected,
                record_id=handle, fixture=fixture_row,
            ),
            _observation(
                address=address, result=ptr,
                evidence_type=EvidenceType.IP_INFRASTRUCTURE, kind="ptr",
                policy_block=identity.prohibited, collected_at=collected,
                fixture=fixture_row,
            ),
        )
        projected.append(ProjectedIp(
            address=address,
            version=identity.version,
            prohibited=identity.prohibited,
            collection_target_allowed=identity.collection_target_allowed,
            registration=registration,
            ptr=ptr,
            observations=observations,
        ))

    primary = min(projected, key=_primary_key) if projected else None

    def value(name: str, fallback: str | None = None) -> str | None:
        collected_value = getattr(primary, name) if primary is not None else None
        if collected_value is None and legacy is not None:
            return getattr(legacy, fallback or name, None)
        return collected_value

    return InfrastructureProjection(
        addresses=tuple(projected),
        primary=primary,
        asn=None,  # a network handle is never treated as an ASN
        asn_org=value("registration_name", "asn_org"),
        country_code=value("country_code", "country"),
        netblock=value("registration_range", "netblock"),
        rdns=value("primary_ptr", "rdns"),
        observations=tuple(item for row in projected for item in row.observations),
    )
