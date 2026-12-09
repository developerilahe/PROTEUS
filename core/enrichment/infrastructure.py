"""Collect registration and reverse DNS for a public IP address.

The collection half of this module only contacts a provider for addresses that
``core.identity.parse_ip_identity`` classifies as permitted public unicast
destinations. The projection half turns collected ``IpInfrastructure`` records
into a collected-only view for the domain scan and the URL inspection path.
No value is inferred: a network handle is never an ASN, a registration country
is never a physical geolocation, and no hosting role, abuse contact, history or
TLS fingerprint is synthesized.

DIE-07A keeps separate projections for registration labels and provider labels.
``provider_labels`` accepts a ``ProviderIpLabels``, a provider result object or
a mapping of canonical IP address to either (the owner wires the adapter). Only
explicitly supplied provider values populate ``asn``, ``asn_org`` (new
semantics), ``asn_domain``, ``provider_country`` and ``provider_continent``.
Legacy ``asn_org``/``country_code`` scalars stay readable for historical
clients but are marked unverified when they contain registration values.
"""

from __future__ import annotations

from collections.abc import Mapping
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

PROJECTION_VERSION = "die-07a-infrastructure-semantics-v1"
_FIXTURE_MARKERS = ("fixture", "offline")
_LIVE_SOURCE = "LIVE PUBLIC"

# IPinfo Lite attribution is mandatory wherever its derived labels are shown.
IPINFO_LITE_LICENSE_REF = "ipinfo-lite-cc-by-sa-4.0"
IPINFO_LITE_ATTRIBUTION = (
    "IPinfo Lite data (c) IPinfo, licensed under CC BY-SA 4.0 "
    "(https://creativecommons.org/licenses/by-sa/4.0/); source: https://ipinfo.io/."
)
_IPINFO_MARKER = "ipinfo"
# Conditions already verified for IPinfo Lite in core/providers/policy.py. They
# are derived from the explicit licence identifier, never from a provider name.
IPINFO_LITE_DATA_USE_RESTRICTIONS: tuple[str, ...] = (
    "ATTRIBUTION_REQUIRED",
    "SHARE_ALIKE_SA_4.0",
)
_IP_LABEL_KEYS = frozenset({
    "ip", "asn", "asn_org", "as_name", "asn_domain", "as_domain",
    "country", "country_code", "continent", "source", "observed_at",
    "collected_at", "license_ref", "attribution", "provenance",
})


def _data_use_restrictions(
    license_ref: str | None, explicit: Any = None
) -> tuple[str, ...]:
    """Read explicit restrictions; otherwise reduce the verified licence id."""
    if explicit:
        values = explicit if isinstance(explicit, (list, tuple, set)) else (explicit,)
        return tuple(dict.fromkeys(str(item) for item in values if item))
    marker = str(license_ref or "").lower()
    if "-by-sa" in marker:
        return IPINFO_LITE_DATA_USE_RESTRICTIONS
    return ()

_UNVERIFIED_ORG = "unverified: IP registration name is not an ASN organization"
_UNVERIFIED_COUNTRY = "unverified: IP registration country is not a physical server location"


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


def _looks_like_ip(value: str) -> bool:
    try:
        ip_address(value)
    except ValueError:
        return False
    return True


def _read(value: Any, name: str, *aliases: str) -> Any:
    """Read an explicit field from a mapping or an object; never infer one."""
    for key in (name, *aliases):
        if value is None:
            continue
        if isinstance(value, Mapping):
            found = value.get(key)
        else:
            found = getattr(value, key, None)
        if found is not None:
            return found
    return None


@dataclass(frozen=True)
class ProviderIpLabels:
    """Explicitly supplied provider labels for one IP address.

    ``observed_at`` is ``None`` when the provider supplies no observation time;
    it is never filled from collection time. No ownership, hosting-role,
    city/VPN/proxy or physical-location claim belongs here.
    """

    ip: str | None = None
    source: str | None = None
    provenance: str | None = None
    asn: str | None = None
    asn_org: str | None = None
    asn_domain: str | None = None
    country: str | None = None
    country_code: str | None = None
    continent: str | None = None
    continent_code: str | None = None
    observed_at: str | None = None
    collected_at: str | None = None
    license_ref: str | None = None
    attribution: str | None = None
    content_fingerprint: str | None = None
    data_use_restrictions: tuple[str, ...] = ()


def provider_labels_from(value: Any) -> ProviderIpLabels | None:
    """Normalize one provider record without inventing missing fields."""
    if value is None or isinstance(value, ProviderIpLabels):
        return value
    # An empty provider-label mapping means "no explicit labels supplied";
    # fall back to flat provider_* fields rather than masking their lineage.
    if isinstance(value, Mapping) and not value:
        return None
    provenance = _read(value, "provenance")
    record = _read(value, "record")
    source = (
        _read(value, "source", "provider_id", "upstream_source", "source_id")
        or _read(provenance, "source_id")
        or _read(record, "source_id")
        or ("ipinfo:lite" if record is not None else None)
    )
    license_ref = (
        _read(value, "license_ref") or _read(provenance, "license_ref")
        or _read(record, "license_ref")
    )
    attribution = (
        _read(value, "attribution") or _read(provenance, "attribution")
        or _read(record, "attribution")
    )
    is_ipinfo = _IPINFO_MARKER in str(source or "").lower()
    resolved_license = license_ref or (IPINFO_LITE_LICENSE_REF if is_ipinfo else None)
    explicit_restrictions = (
        _read(value, "data_use_restrictions")
        or _read(provenance, "data_use_restrictions")
        or _read(record, "data_use_restrictions")
    )
    prov_label = (
        _read(value, "provenance_label")
        or _read(provenance, "label")
        or (_read(provenance, "provenance") if isinstance(provenance, Mapping) else (provenance if isinstance(provenance, str) else None))
    )
    return ProviderIpLabels(
        ip=_read(value, "ip") or _read(record, "ip"),
        source=source,
        provenance=prov_label,
        asn=_read(value, "asn", "provider_asn") or _read(record, "asn"),
        asn_org=(
            _read(value, "asn_org", "as_name", "provider_asn_org")
            or _read(record, "as_name", "asn_org")
        ),
        asn_domain=(
            _read(value, "asn_domain", "as_domain", "provider_asn_domain")
            or _read(record, "as_domain", "asn_domain")
        ),
        country=(
            _read(value, "country", "provider_country") or _read(record, "country")
        ),
        country_code=(
            _read(value, "country_code", "provider_country_code")
            or _read(record, "country_code")
        ),
        continent=(
            _read(value, "continent", "provider_continent") or _read(record, "continent")
        ),
        continent_code=(
            _read(value, "continent_code", "provider_continent_code")
            or _read(record, "continent_code")
        ),
        observed_at=_read(value, "observed_at", "provider_observed_at") or _read(provenance, "observed_at"),
        collected_at=(
            _read(value, "collected_at", "provider_collected_at")
            or _read(record, "collected_at")
            or _read(provenance, "collection_time")
        ),
        license_ref=resolved_license,
        attribution=attribution or (IPINFO_LITE_ATTRIBUTION if is_ipinfo else None),
        content_fingerprint=(
            _read(value, "content_fingerprint")
            or _read(record, "content_fingerprint")
            or _read(provenance, "content_fingerprint")
        ),
        data_use_restrictions=_data_use_restrictions(resolved_license, explicit_restrictions),
    )


def infrastructure_facts_view(facts: Any) -> dict[str, Any]:
    """Read the projected infrastructure fields from facts (object or mapping).

    Consumers in ``intel``, ``ai_analyst`` and ``exporters`` use this view so the
    legacy keys and the explicit new keys can never be silently conflated.
    """
    raw_labels = _read(facts, "provider_labels")
    if (
        isinstance(raw_labels, Mapping)
        and raw_labels
        and not _IP_LABEL_KEYS.intersection({str(k) for k in raw_labels})
        and all(_looks_like_ip(str(k)) for k in raw_labels)
    ):
        a_records = tuple(_read(facts, "a_records") or ())
        primary_ip = next((ip for ip in a_records if ip in raw_labels), None)
        if primary_ip is None:
            primary_ip = sorted(str(k) for k in raw_labels)[0]
        raw_labels = raw_labels[primary_ip]
    labels = provider_labels_from(raw_labels)
    if labels is None and facts is not None:
        flat = {
            key: _read(facts, f"provider_{key}")
            for key in (
                "ip", "source", "asn", "asn_org", "asn_domain", "country",
                "country_code", "continent", "observed_at", "collected_at",
            )
        }
        flat["license_ref"] = _read(facts, "license_ref")
        flat["attribution"] = _read(facts, "attribution")
        if any(value is not None for value in flat.values()):
            labels = provider_labels_from(flat)

    def field(name: str, *aliases: str) -> Any:
        return _read(facts, name, *aliases)

    registration_country = field("network_registration_country")
    provider_country = labels.country if labels else None
    provider_asn_org = labels.asn_org if labels else None
    provider_asn = labels.asn if labels else None
    basis = str(field("asn_basis") or "")
    if "provider reported" in basis:
        provider_asn_org = provider_asn_org or field("asn_org")
        provider_asn = provider_asn or field("asn")
    if "provider label" in str(field("country_basis") or ""):
        provider_country = provider_country or field("country")
    legacy_org = field("asn_org")
    legacy_country = field("country")
    unverified = []
    if legacy_org and not provider_asn_org:
        unverified.append("asn_org")
    if legacy_country and not provider_country:
        unverified.append("country")
    unverified.extend(str(item) for item in (field("legacy_unverified") or ()))

    conflicts = [dict(item) for item in (field("conflicts") or ())]
    reg_name = field("network_registration_name")
    if not conflicts:
        if provider_asn_org and reg_name and provider_asn_org != reg_name:
            conflicts.append({
                "field": "asn_org_vs_network_registration_name",
                "provider_value": provider_asn_org,
                "registration_value": reg_name,
                "semantics": "different fields; not reconciled",
            })
        if provider_country and registration_country and provider_country != registration_country:
            conflicts.append({
                "field": "provider_country_vs_registration_country",
                "provider_value": provider_country,
                "registration_value": registration_country,
                "semantics": "different fields; not reconciled",
            })

    return {
        "ip": field("ip"),
        "ip_version": field("ip_version"),
        "asn": field("asn"),
        "asn_org": legacy_org,
        "country": legacy_country,
        "netblock": field("netblock"),
        "rdns": field("rdns"),
        "network_registration_name": reg_name,
        "network_registration_handle": field("network_registration_handle"),
        "network_registration_range": field("network_registration_range"),
        "network_registration_country": registration_country,
        "network_registration_org": field("network_registration_org"),
        "provider_asn": provider_asn,
        "provider_asn_org": provider_asn_org,
        "provider_asn_domain": labels.asn_domain if labels else None,
        "provider_country": provider_country,
        "provider_country_code": labels.country_code if labels else None,
        "provider_continent": labels.continent if labels else None,
        "provider_source": labels.source if labels else None,
        "provider_provenance": labels.provenance if labels else None,
        "provider_observed_at": labels.observed_at if labels else None,
        "provider_collected_at": labels.collected_at if labels else None,
        "license_ref": labels.license_ref if labels else None,
        "attribution": labels.attribution if labels else None,
        "ptr_records": tuple(field("ptr_records") or ()),
        "asn_basis": field("asn_basis", "asn_org_basis"),
        "country_basis": field("country_basis"),
        "legacy_unverified": tuple(dict.fromkeys(unverified)),
        "conflicts": tuple(conflicts),
    }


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


def _provider_label_observation(
    *, address: str, labels: ProviderIpLabels, collected_at: str
) -> EvidenceObservation:
    """Normalize explicitly supplied provider labels as one observation.

    Only projected label values are summarized; no raw provider body is stored.
    IPinfo Lite supplies no observation time, so it stays unknown and never
    earns current-observation credit.
    """
    parts: list[str] = []
    structured: dict[str, Any] = {"ip": address}
    for label, name in (
        ("ASN", "asn"),
        ("ASN organization", "asn_org"),
        ("ASN domain", "asn_domain"),
        ("country code", "country_code"),
        ("country", "country"),
        ("continent code", "continent_code"),
        ("continent", "continent"),
    ):
        value = getattr(labels, name, None)
        if value:
            parts.append(f"{label}={value}")
            structured[name] = str(value)[:128]
    summary = "; ".join(parts)
    uncertainty: list[str] = []
    if labels.observed_at is None:
        structured["observed_at_status"] = "UNKNOWN"
        uncertainty.append("NO_OBSERVATION_TIME")
        if summary:
            summary += " (observation time unknown)"
    else:
        structured["observed_at_status"] = "PROVIDER_REPORTED"
    source = labels.source or "unknown"
    prov_text = str(labels.provenance or "").strip().upper()
    provenance = (
        Provenance.FIXTURE
        if prov_text == "FIXTURE" or _fixture_source(source)
        else Provenance.PROVIDER_REPORTED
    )
    return make_observation(
        domain=address,
        evidence_type=EvidenceType.IP_INFRASTRUCTURE,
        dimension=VerificationDimension.DNS,
        provider_id=source.split(":")[0],
        upstream_source=source,
        observed_at=labels.observed_at,
        collected_at=labels.collected_at or collected_at,
        polarity=EvidencePolarity.POSITIVE,
        value=summary[:256] or None,
        status=CollectionStatus.OBSERVED,
        observation_identity=labels.content_fingerprint,
        provenance=provenance,
        entity_scope=EntityScope.IP_ADDRESS,
        scope_key=address,
        current_observation_credit=False,
        license_ref=labels.license_ref,
        attribution=labels.attribution,
        data_use_restrictions=labels.data_use_restrictions,
        comparison_parameters=structured,
        uncertainty=tuple(uncertainty),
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
    def ip(self) -> str:
        return self.address

    @property
    def ip_version(self) -> int | None:
        return self.version

    @property
    def registration_name(self) -> str | None:
        return getattr(self.registration.data, "name", None) if _found(self.registration) else None

    @property
    def network_registration_name(self) -> str | None:
        return self.registration_name

    @property
    def registration_handle(self) -> str | None:
        return getattr(self.registration.data, "handle", None) if _found(self.registration) else None

    @property
    def network_registration_handle(self) -> str | None:
        return self.registration_handle

    @property
    def registration_range(self) -> str | None:
        if not _found(self.registration):
            return None
        data = self.registration.data
        start, end = getattr(data, "start_address", None), getattr(data, "end_address", None)
        return f"{start} - {end}" if start and end else None

    @property
    def network_registration_range(self) -> str | None:
        return self.registration_range

    @property
    def country_code(self) -> str | None:
        return getattr(self.registration.data, "country_code", None) if _found(self.registration) else None

    @property
    def network_registration_country(self) -> str | None:
        return self.country_code

    @property
    def network_registration_org(self) -> str | None:
        """Only an org explicitly carried by the registration record."""
        if not _found(self.registration):
            return None
        return _read(self.registration.data, "org", "organisation", "organization")

    @property
    def ptr_names(self) -> tuple[str, ...]:
        return tuple(self.ptr.data) if _found(self.ptr) else ()

    @property
    def ptr_records(self) -> tuple[str, ...]:
        return self.ptr_names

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
    """Collected-only view shared by the resolver and the URL evaluator.

    ``asn`` and ``asn_org`` retain their legacy keys for compatibility. When a
    provider label is supplied, they carry the provider's ASN/AS-org and
    ``asn_basis`` records that fact. Otherwise ``asn_org`` keeps the legacy
    registration name and is explicitly marked unverified. ``country_code`` is
    always the registration country and is never a physical server location.
    """

    addresses: tuple[ProjectedIp, ...]
    primary: ProjectedIp | None
    asn: str | None
    asn_org: str | None
    country_code: str | None
    netblock: str | None
    rdns: str | None
    observations: tuple[EvidenceObservation, ...]
    projection_version: str = PROJECTION_VERSION
    ip: str | None = None
    ip_version: int | None = None
    network_registration_name: str | None = None
    network_registration_handle: str | None = None
    network_registration_range: str | None = None
    network_registration_country: str | None = None
    network_registration_org: str | None = None
    provider_asn: str | None = None
    provider_asn_org: str | None = None
    provider_asn_domain: str | None = None
    provider_country: str | None = None
    provider_country_code: str | None = None
    provider_continent: str | None = None
    provider_source: str | None = None
    provider_provenance: str | None = None
    provider_observed_at: str | None = None
    provider_collected_at: str | None = None
    ptr_records: tuple[str, ...] = ()
    license_ref: str | None = None
    attribution: str | None = None
    asn_basis: str = "not collected"
    country_basis: str = "not collected"
    legacy_unverified: tuple[str, ...] = ()
    field_basis: tuple[tuple[str, str], ...] = ()
    conflicts: tuple[dict[str, Any], ...] = ()

    @property
    def evidence_ids(self) -> tuple[str, ...]:
        return tuple(item.observation_id for item in self.observations)

    @property
    def facts_view(self) -> dict[str, Any]:
        """The explicit representation consumers should read."""
        return {
            "ip": self.ip,
            "ip_version": self.ip_version,
            "asn": self.asn,
            "asn_org": self.asn_org,
            "asn_basis": self.asn_basis,
            "country": self.country_code,
            "country_basis": self.country_basis,
            "netblock": self.netblock,
            "rdns": self.rdns,
            "network_registration_name": self.network_registration_name,
            "network_registration_handle": self.network_registration_handle,
            "network_registration_range": self.network_registration_range,
            "network_registration_country": self.network_registration_country,
            "network_registration_org": self.network_registration_org,
            "provider_asn": self.provider_asn,
            "provider_asn_org": self.provider_asn_org,
            "provider_asn_domain": self.provider_asn_domain,
            "provider_country": self.provider_country,
            "provider_country_code": self.provider_country_code,
            "provider_continent": self.provider_continent,
            "provider_source": self.provider_source,
            "provider_provenance": self.provider_provenance,
            "provider_observed_at": self.provider_observed_at,
            "provider_collected_at": self.provider_collected_at,
            "license_ref": self.license_ref,
            "attribution": self.attribution,
            "ptr_records": self.ptr_records,
            "legacy_unverified": self.legacy_unverified,
            "field_basis": dict(self.field_basis),
            "conflicts": self.conflicts,
        }


def _primary_key(item: ProjectedIp) -> tuple[int, int]:
    return (item.version or 9, int(ip_address(item.address)))


def project_infrastructure(
    records: Iterable[IpInfrastructure] | None,
    *,
    facts: Any | None = None,
    collected_at: str | None = None,
    provider_labels: Any | None = None,
) -> InfrastructureProjection:
    """Project genuinely collected IP registration/PTR evidence.

    ``facts`` is an optional *legacy live* DnsFacts fallback for callers that
    were handed facts without the corresponding enrichment. Fixture-origin
    facts are ignored. ``provider_labels`` is an optional explicit provider
    record (or a canonical-IP mapping of records); only values present there
    populate ASN/AS-org/AS-domain/provider country and continent. Unsupported
    fields (hosting role, abuse contact, history, TLS fingerprint) stay
    unavailable, and an absent provider observation time stays unknown.
    """
    collected = collected_at or _now()
    legacy = facts if getattr(facts, "source", None) == _LIVE_SOURCE else None
    labels_input = (
        provider_labels if provider_labels is not None
        else _read(facts, "provider_labels") if legacy is not None
        else None
    )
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

    def _is_ip_keyed_mapping(value: Any) -> bool:
        if not isinstance(value, Mapping) or not value:
            return False
        keys = {str(key) for key in value}
        return not _IP_LABEL_KEYS.intersection(keys) and all(_looks_like_ip(key) for key in keys)

    def _has_provider_values(item: ProviderIpLabels | None) -> bool:
        return item is not None and any((
            item.asn, item.asn_org, item.asn_domain, item.country,
            item.country_code, item.continent, item.continent_code,
            item.license_ref, item.attribution,
        ))

    ip_keyed = _is_ip_keyed_mapping(labels_input)

    def labels_for(address: str | None) -> ProviderIpLabels | None:
        if labels_input is None:
            return None
        if ip_keyed:
            if address and address in labels_input:
                return provider_labels_from(labels_input[address])
            if address is None:
                first_ip = sorted(str(k) for k in labels_input)[0]
                parsed = provider_labels_from(labels_input[first_ip])
                if parsed is not None and not parsed.ip:
                    return ProviderIpLabels(**{**parsed.__dict__, "ip": first_ip})
                return parsed
            return None
        if isinstance(labels_input, Mapping) and labels_input:
            keys = {str(key) for key in labels_input}
            if address and address in labels_input and not _IP_LABEL_KEYS.intersection(keys):
                return provider_labels_from(labels_input[address])
        return provider_labels_from(labels_input)

    labels = labels_for(primary.address if primary is not None else None)
    provider_asn = labels.asn if labels else None
    provider_asn_org = labels.asn_org if labels else None
    provider_asn_domain = labels.asn_domain if labels else None
    provider_country = labels.country if labels else None
    provider_country_code = labels.country_code if labels else None
    provider_continent = labels.continent if labels else None
    registration_name = value("registration_name")
    registration_country = value("country_code")
    legacy_asn = getattr(legacy, "asn", None) if legacy is not None else None

    # ASN is never inferred from a network handle: it is provider-reported or
    # carried forward from live facts by the owner's integration.
    asn = provider_asn or legacy_asn
    asn_org = provider_asn_org or registration_name or (
        getattr(legacy, "asn_org", None) if legacy is not None else None
    )
    if provider_asn_org:
        asn_basis = "provider reported" if labels and labels.observed_at else (
            "provider reported / observation time unknown"
        )
    elif asn_org:
        asn_basis = _UNVERIFIED_ORG
    else:
        asn_basis = "not collected"
    if provider_country or provider_country_code:
        country_basis = (
            "provider label; not a physical server location (observation time unknown)"
        )
    elif registration_country:
        country_basis = _UNVERIFIED_COUNTRY
    else:
        country_basis = "not collected"

    legacy_unverified: list[str] = []
    if asn_org and not provider_asn_org:
        legacy_unverified.append("asn_org")
    if registration_country and not (provider_country or provider_country_code):
        legacy_unverified.append("country_code")

    conflicts: list[dict[str, Any]] = []
    if provider_asn_org and registration_name and provider_asn_org != registration_name:
        conflicts.append({
            "field": "asn_org_vs_network_registration_name",
            "provider_value": provider_asn_org,
            "registration_value": registration_name,
            "semantics": "different fields; not reconciled",
        })
    provider_country_label = provider_country_code or provider_country
    if provider_country_label and registration_country and provider_country_label != registration_country:
        conflicts.append({
            "field": "provider_country_vs_registration_country",
            "provider_value": provider_country_label,
            "registration_value": registration_country,
            "semantics": "different fields; not reconciled",
        })

    provider_obs_list: list[EvidenceObservation] = []
    if ip_keyed and isinstance(labels_input, Mapping):
        for ip_key in sorted(str(k) for k in labels_input):
            item_labels = provider_labels_from(labels_input[ip_key])
            if _has_provider_values(item_labels):
                assert item_labels is not None
                provider_obs_list.append(
                    _provider_label_observation(
                        address=item_labels.ip or ip_key,
                        labels=item_labels,
                        collected_at=collected,
                    )
                )
    else:
        address = primary.address if primary is not None else (labels.ip if labels else None)
        if _has_provider_values(labels) and address:
            assert labels is not None
            provider_obs_list.append(
                _provider_label_observation(
                    address=address, labels=labels, collected_at=collected
                )
            )
    provider_observations: tuple[EvidenceObservation, ...] = tuple(provider_obs_list)

    field_basis = (
        ("asn", asn_basis),
        ("asn_org", asn_basis),
        ("country_code", country_basis),
        ("provider_country", country_basis),
        ("network_registration_name", "RDAP network registration name; not an ASN org"),
        ("network_registration_country", "RDAP registration country; not server location"),
        ("ptr_records", "DNS reverse lookup" if primary is not None and _found(primary.ptr) else "not collected"),
    )
    return InfrastructureProjection(
        addresses=tuple(projected),
        primary=primary,
        asn=asn,
        asn_org=asn_org,
        country_code=registration_country,  # legacy key: registration country only
        netblock=value("registration_range", "netblock"),
        rdns=value("primary_ptr", "rdns"),
        observations=(
            tuple(item for row in projected for item in row.observations)
            + provider_observations
        ),
        ip=primary.address if primary is not None else None,
        ip_version=primary.version if primary is not None else None,
        network_registration_name=registration_name,
        network_registration_handle=primary.registration_handle if primary else None,
        network_registration_range=primary.registration_range if primary else None,
        network_registration_country=registration_country,
        network_registration_org=primary.network_registration_org if primary else None,
        provider_asn=provider_asn,
        provider_asn_org=provider_asn_org,
        provider_asn_domain=provider_asn_domain,
        provider_country=provider_country,
        provider_country_code=provider_country_code,
        provider_continent=provider_continent,
        provider_source=labels.source if labels else None,
        provider_provenance=(
            labels.provenance or (
                "provider reported" if labels and labels.observed_at else
                "provider reported / observation time unknown"
            )
        ) if labels else None,
        provider_observed_at=labels.observed_at if labels else None,
        provider_collected_at=(labels.collected_at or collected) if labels else None,
        ptr_records=primary.ptr_records if primary else (),
        license_ref=labels.license_ref if labels else None,
        attribution=labels.attribution if labels else None,
        asn_basis=asn_basis,
        country_basis=country_basis,
        legacy_unverified=tuple(legacy_unverified),
        field_basis=field_basis,
        conflicts=tuple(conflicts),
    )
