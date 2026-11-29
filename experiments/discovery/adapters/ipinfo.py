"""Offline IPinfo Lite evidence adapter (DIE-05B-R).

Maps sanitized IPinfo Lite values to DIE-03-style observations and to an
explicit DIE-03 evidence projection. There is no provider client, HTTP call,
credential resolution, database or production import here.

Semantics are deliberately fail-closed:

* IPinfo Lite reports the ASN's registered organization, not the site owner;
* its country is a provider-reported registration/geographic label, not the
  physical location of a server;
* two domains sharing an ASN are not evidence of common control or a campaign;
* Lite supplies no observation timestamp; collection time is never promoted to
  observation time;
* no city, VPN or proxy value exists in Lite and none is invented;
* the data is CC BY-SA 4.0 with required attribution; no threat verdict and no
  discovery introduction is derived from it.
"""
from __future__ import annotations

import hashlib
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from enum import Enum
from typing import Any

from experiments.discovery import contracts
from experiments.discovery.adapters import failure_observation
from experiments.discovery.contracts import (
    CollectionOutcome,
    DiscoveryObservation,
    DiscoveryOrigin,
    Freshness,
    Provenance,
)

from experiments.providers.ipinfo import ATTRIBUTION_NOTE, LICENSE_REF

DEFAULT_SOURCE_ID = "ipinfo"
POLICY_VERSION = "die05br-ipinfo-adapter-v1"
THREAT_VERDICT = contracts.THREAT_VERDICT
CLASSIFICATION = "REAL_PROVIDER_EVALUATION"
_LITE_FIELDS = (
    "asn", "as_name", "as_domain", "country_code", "country",
    "continent_code", "continent",
)
_UNAVAILABLE_IN_LITE = ("city", "vpn", "proxy", "region", "latitude", "longitude")


class IpinfoObservationType(str, Enum):
    """Local type: the DIE-05A contract has no ASN/geography member."""

    IP_ATTRIBUTION = "IP_ATTRIBUTION"


@dataclass(frozen=True, slots=True)
class ParseStats:
    records_read: int = 0
    records_rejected: int = 0
    duplicates_dropped: int = 0


@dataclass(frozen=True, slots=True)
class ObservationBatch:
    observations: tuple[DiscoveryObservation, ...]
    stats: ParseStats

    def __iter__(self):
        return iter(self.observations)

    def __len__(self) -> int:
        return len(self.observations)


def _source_metadata(record: Mapping[str, Any], attribution: str) -> dict[str, Any]:
    return {
        "entity_scope": "IP_ADDRESS",
        "record_kind": "provider_reported_lite",
        "query_kind": "known_ip_enrichment",
        "asn_org_is_site_owner": False,
        "asn_is_autonomous_system": True,
        "as_name_is_asn_organization": True,
        "country_is_physical_server_location": False,
        "country_is_provider_reported_label": True,
        "shared_asn_is_campaign": False,
        "shared_asn_not_common_control": True,
        "observation_time_supplied": False,
        "observation_time_source": "NOT_SUPPLIED_BY_LITE",
        "collection_time_is_observation_time": False,
        "city_vpn_proxy_claimed": False,
        "threat_verdict": THREAT_VERDICT,
        "maliciousness_claim": False,
        "discovery_eligible": False,
        "production_integration": False,
        "license_ref": LICENSE_REF,
        "license_status": "AUTHORIZED" if record.get("license_ref") == LICENSE_REF else "UNRESOLVED",
        "attribution": attribution,
        "attribution_required": True,
        "source_id": record.get("source_id", "ipinfo:lite"),
        "unavailable_fields": sorted(
            key for key in (*_LITE_FIELDS, *_UNAVAILABLE_IN_LITE)
            if not record.get(key)
        ),
        "asn": record.get("asn"),
        "as_name": record.get("as_name"),
        "as_domain": record.get("as_domain"),
        "country_code": record.get("country_code"),
        "country": record.get("country"),
        "continent_code": record.get("continent_code"),
        "continent": record.get("continent"),
    }


def transform_record(
    record: Mapping[str, Any],
    index: int,
    *,
    source_id: str = DEFAULT_SOURCE_ID,
    attribution: str = ATTRIBUTION_NOTE,
) -> DiscoveryObservation:
    """Map one sanitized Lite record; malformed records become FAILURE observations."""
    ip = str(record.get("ip", "")).strip() if isinstance(record, Mapping) else ""
    if not ip:
        return failure_observation(
            source_id=source_id, index=index, reason="missing_ip",
            detail="a sanitized Lite record must name an IP literal",
        )
    if record.get("license_ref") != LICENSE_REF:
        return failure_observation(
            source_id=source_id, index=index, reason="license_not_resolved",
            detail="Lite evidence requires the resolved CC BY-SA 4.0 license reference",
        )
    if not str(attribution).strip():
        return failure_observation(
            source_id=source_id, index=index, reason="attribution_missing",
            detail="CC BY-SA 4.0 attribution note is required",
        )

    fingerprint_input = "|".join(
        (source_id, ip, *[str(record.get(key) or "") for key in _LITE_FIELDS],
         str(record.get("collected_at") or ""))
    )
    metadata = _source_metadata(record, attribution)
    return DiscoveryObservation(
        source_id=source_id,
        observation_type=IpinfoObservationType.IP_ATTRIBUTION,
        original_entity=ip,
        canonical_entity=ip,
        canonical_hostname="",
        registrable_domain="",
        entity_type="ip",
        origin=DiscoveryOrigin.KNOWN_ENTITY_ENRICHMENT,
        source_record_id=f"ipinfo-lite:{ip}",
        observed_at=None,
        collected_at=record.get("collected_at"),
        freshness=Freshness.UNKNOWN,
        provenance=Provenance.PROVIDER_REPORTED,
        outcome=CollectionOutcome.SUCCESS_WITH_VALUE,
        license_ref=LICENSE_REF,
        content_fingerprint=hashlib.sha256(fingerprint_input.encode("utf-8")).hexdigest(),
        source_metadata=metadata,
    )


def parse_records(
    records: Iterable[Mapping[str, Any]],
    *,
    source_id: str = DEFAULT_SOURCE_ID,
    attribution: str = ATTRIBUTION_NOTE,
) -> ObservationBatch:
    """Parse bounded sanitized Lite records into typed observations."""
    stats = ParseStats()
    observations: list[DiscoveryObservation] = []
    seen: set[str] = set()
    for index, record in enumerate(records):
        stats = ParseStats(
            records_read=stats.records_read + 1,
            records_rejected=stats.records_rejected,
            duplicates_dropped=stats.duplicates_dropped,
        )
        observation = transform_record(record, index, source_id=source_id, attribution=attribution)
        if observation.observation_type is contracts.ObservationType.FAILURE:
            stats = ParseStats(
                records_read=stats.records_read,
                records_rejected=stats.records_rejected + 1,
                duplicates_dropped=stats.duplicates_dropped,
            )
        elif observation.canonical_entity in seen:
            stats = ParseStats(
                records_read=stats.records_read,
                records_rejected=stats.records_rejected,
                duplicates_dropped=stats.duplicates_dropped + 1,
            )
            continue
        else:
            seen.add(observation.canonical_entity)
        observations.append(observation)
    return ObservationBatch(tuple(observations), stats)


def to_die03_evidence(observations: Iterable[DiscoveryObservation]) -> tuple[dict[str, Any], ...]:
    """Project observations into DIE-03-style evidence with provenance and license."""
    evidence: list[dict[str, Any]] = []
    for observation in observations:
        if observation.observation_type is contracts.ObservationType.FAILURE:
            continue
        metadata = dict(observation.source_metadata)
        evidence.append({
            "checkpoint": "DIE-03",
            "evidence_type": "IP_ATTRIBUTION",
            "source_id": observation.source_id,
            "source": "ipinfo:lite",
            "entity": observation.canonical_entity,
            "entity_scope": "IP_ADDRESS",
            "scope_key": observation.canonical_entity,
            "provenance": observation.provenance.value,
            "collection_status": "OBSERVED",
            "observed_at": observation.observed_at,
            "observed_at_source": "NOT_SUPPLIED_BY_LITE",
            "collected_at": observation.collected_at,
            "is_current_observation": False,
            "source_record_id": observation.source_record_id,
            "content_fingerprint": observation.content_fingerprint,
            "license_ref": observation.license_ref,
            "attribution": metadata.get("attribution"),
            "license_status": metadata.get("license_status"),
            "source_metadata": metadata,
            "classification": CLASSIFICATION,
            "production_equivalent": False,
            "threat_verdict": THREAT_VERDICT,
            "can_introduce_discovery": observation.can_introduce_discovery,
        })
    return tuple(evidence)


def compare_with_projection(
    record: Mapping[str, Any], projected: Any
) -> dict[str, Any]:
    """Compare Lite values with existing collected-only RDAP/PTR projection.

    Differences are reported as semantic conflicts, never silently reconciled:
    an RDAP network registration name is not an ASN organization, a registration
    country is not a physical server location, and the production projection
    never emits an ASN.
    """
    def field(name: str) -> Any:
        if isinstance(projected, Mapping):
            return projected.get(name)
        return getattr(projected, name, None)

    lite_asn = record.get("asn")
    project_asn = field("asn")
    lite_name = record.get("as_name")
    project_name = field("asn_org")
    lite_country = record.get("country_code")
    project_country = field("country_code")
    project_ptr = field("primary_ptr")
    return {
        "asn_recovered_by_lite": bool(lite_asn) and not project_asn,
        "projection_asn_always_unavailable": project_asn is None,
        "asn_org_label_conflict": bool(lite_name and project_name and lite_name != project_name),
        "asn_org_and_rdap_network_name_are_different_semantics": True,
        "country_conflict": bool(lite_country and project_country and lite_country != project_country),
        "registration_country_not_physical_location": True,
        "ptr_not_available_from_lite": True,
        "ptr_from_existing_projection": project_ptr,
        "shared_asn_not_common_control": True,
        "city_vpn_proxy_not_available": True,
    }


__all__ = [
    "DEFAULT_SOURCE_ID", "POLICY_VERSION", "THREAT_VERDICT", "CLASSIFICATION",
    "LICENSE_REF", "IpinfoObservationType", "ParseStats", "ObservationBatch",
    "transform_record", "parse_records", "to_die03_evidence", "compare_with_projection",
]
