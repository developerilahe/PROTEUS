"""Offline, source-shaped WhoisFreaks-like NRD sample adapter (DIE-05B Stage 1).

This adapter reads an already-exported local snapshot. It performs no network
request, download, provider authentication or archive execution, and is not
imported by production code.

Semantics are deliberately narrow:

* NRD = newly registered domain (registry creation date). It is never NOD/NOH
  (first observation by passive-DNS sensors) and never proves activation.
* A registration date is carried only when the source genuinely supplies one.
  Snapshot date and download time are never promoted to registration time.
* Only domain-only fields are retained. Personal WHOIS data is discarded.
* Offline sample mode defaults to ``license_ref="UNRESOLVED"``. Real mode
  requires explicit license authorization and a resolved license reference.
"""
from __future__ import annotations

import hashlib
import time
from collections.abc import Callable, Iterator
from dataclasses import replace
from enum import Enum
from pathlib import Path
from typing import Any, Mapping

from core.identity import parse_domain_identity
from experiments.discovery.adapters import (
    ParseStats,
    RecordRejected,
    StreamLimits,
    StreamReport,
    failure_observation,
    first_str,
    ingest_stream,
    invalid_name_observation,
    iter_indexed_records,
    iter_json_array_stream,
    iter_source_records,
    normalize_timestamp,
    observation_batch,
)
from experiments.discovery.contracts import (
    CollectionOutcome,
    DiscoveryObservation,
    DiscoveryOrigin,
    Freshness,
    Provenance,
)

DEFAULT_SOURCE_ID = "nrd_sample"
DEFAULT_LICENSE_REF = "UNRESOLVED"
SAMPLE_MODE = "offline_sample"
REAL_MODE = "real"

_REGISTRATION_KEYS = ("registration_date", "registered_at", "creation_date", "whois_creation_date")
_SNAPSHOT_KEYS = ("snapshot_date", "snapshot_at", "captured_at", "feed_date")
_AVAILABILITY_KEYS = ("availability_at", "available_at", "first_available_at")
_RECORD_ID_KEYS = ("source_record_id", "record_id", "id")
_DOMAIN_KEYS = ("domain", "domain_name", "name")
_REGISTRY_KEYS = ("registry", "registry_operator")
_SNAPSHOT_ID_KEYS = ("snapshot_id",)

# Personal WHOIS content is never copied into an observation or its metadata.
_PERSONAL_WHOIS_KEYS = frozenset({
    "registrant", "registrant_name", "registrant_organization", "registrant_org",
    "registrant_email", "registrant_phone", "registrant_fax", "registrant_address",
    "admin", "admin_name", "admin_organization", "admin_email", "admin_phone",
    "tech", "tech_name", "tech_organization", "tech_email", "tech_phone",
    "billing", "billing_name", "billing_email", "billing_phone",
    "person", "organization", "email", "phone", "fax", "address", "street",
    "city", "postal_code", "country", "created_by", "updated_by",
})
_MAX_METADATA_KEYS = 32
_MAX_METADATA_VALUE_CHARS = 512


class NrdObservationType(str, Enum):
    """Local type: the DIE-05A contract has no NRD member and NOD/NOH are wrong."""

    NEW_REGISTRATION = "NEW_REGISTRATION"


class LicenseError(PermissionError):
    """Real-mode NRD use requires explicit, owner-supplied license authorization."""


def check_license(
    mode: str, license_ref: str, license_authorization: str | None = None
) -> None:
    """Gate real mode; offline sample mode remains unresolved by default."""
    if mode not in (SAMPLE_MODE, REAL_MODE):
        raise ValueError(f"unknown NRD adapter mode: {mode!r}")
    if mode == REAL_MODE:
        if not isinstance(license_authorization, str) or not license_authorization.strip():
            raise LicenseError("real NRD mode requires explicit license_authorization")
        if license_ref == DEFAULT_LICENSE_REF:
            raise LicenseError("real NRD mode requires a resolved license_ref")
    if not isinstance(license_ref, str) or not license_ref.strip():
        raise ValueError("license_ref must be a non-empty string")


def iter_records(path: Path, *, limit: int | None = None) -> Iterator[dict[str, Any]]:
    """Stream bounded DIE-05A-style snapshots (per-snapshot cap still applies)."""
    yield from iter_source_records(path, limit=limit)


def iter_stream_records(
    path: Path, *, limits: StreamLimits | None = None, allow_archives: bool = False
) -> Iterator[tuple[int, dict[str, Any]]]:
    """Stream arbitrary-size snapshots without the legacy 10k per-file cap."""
    yield from iter_json_array_stream(path, limits=limits, allow_archives=allow_archives)


def _normalize(value: Any, field_name: str) -> str | None:
    try:
        return normalize_timestamp(value)
    except (ValueError, TypeError):
        raise RecordRejected("invalid_timestamp", f"{field_name} must be an ISO-8601 timestamp")


def _filtered_source_metadata(record: dict[str, Any]) -> tuple[dict[str, Any], int]:
    raw = record.get("source_metadata", record.get("metadata"))
    if raw is None:
        return {}, 0
    if not isinstance(raw, dict):
        raise RecordRejected("invalid_source_metadata", "source_metadata must be an object")
    filtered: dict[str, Any] = {}
    discarded = 0
    for key in sorted(raw):
        if not isinstance(key, str) or key.lower() in _PERSONAL_WHOIS_KEYS:
            discarded += 1
            continue
        if len(filtered) >= _MAX_METADATA_KEYS:
            discarded += 1
            continue
        value = raw[key]
        if value is None or isinstance(value, bool):
            filtered[key] = value
        elif isinstance(value, (int, float)):
            filtered[key] = value
        elif isinstance(value, str):
            if len(value) > _MAX_METADATA_VALUE_CHARS:
                discarded += 1
                continue
            filtered[key] = value
        else:
            discarded += 1
    return filtered, discarded


def transform_record(
    record: dict[str, Any],
    index: int,
    *,
    source_id: str = DEFAULT_SOURCE_ID,
    license_ref: str = DEFAULT_LICENSE_REF,
    mode: str = SAMPLE_MODE,
    license_authorization: str | None = None,
) -> DiscoveryObservation:
    """Map one source-shaped record; malformed records become FAILURE observations.

    ``index`` is stable across batch boundaries and is reported for accounting.
    This function never derives a registration, activation or first-seen time.
    """
    check_license(mode, license_ref, license_authorization)
    try:
        domain_raw = first_str(record, *_DOMAIN_KEYS)
        if domain_raw is None:
            raise RecordRejected("missing_domain", "domain name is required")
        source_record_id = first_str(record, *_RECORD_ID_KEYS)
        if source_record_id is None:
            raise RecordRejected("missing_source_record_id", "stable source record id is required")
        snapshot_at = _normalize(first_str(record, *_SNAPSHOT_KEYS), "snapshot_date")
        if snapshot_at is None:
            raise RecordRejected("missing_snapshot_date", "explicit snapshot date is required")
        availability_at = _normalize(first_str(record, *_AVAILABILITY_KEYS), "availability_at")
        registration_at = _normalize(first_str(record, *_REGISTRATION_KEYS), "registration_date")
        filtered, personal_discarded = _filtered_source_metadata(record)
    except RecordRejected as exc:
        return failure_observation(
            source_id=source_id, index=index, reason=exc.reason, detail=exc.detail
        )

    identity = parse_domain_identity(domain_raw)
    if not identity.canonical_hostname:
        code = identity.rejection.code.value if identity.rejection else "invalid_name"
        return invalid_name_observation(
            source_id=source_id,
            index=index,
            name=domain_raw,
            reason="invalid_name",
            detail=code,
            source_record_id=source_record_id,
        )

    snapshot_id = first_str(record, *_SNAPSHOT_ID_KEYS) or f"nrd:{snapshot_at}"
    registry = first_str(record, *_REGISTRY_KEYS)
    tld = first_str(record, "tld") or identity.public_suffix
    real_mode = mode == REAL_MODE
    license_status = (
        "EXPLICIT_AUTHORIZATION" if real_mode
        else "UNRESOLVED" if license_ref == DEFAULT_LICENSE_REF
        else "SAMPLE_DECLARED"
    )
    fingerprint_input = "|".join(
        (identity.canonical_hostname, source_record_id, snapshot_at, registration_at or "")
    )
    metadata = {
        "feed_type": "NRD",
        "registration_at": registration_at,
        "registration_time_source": "source_supplied" if registration_at else "not_supplied",
        "registration_from_download": False,
        "registration_from_snapshot": False,
        "activation_inferred_from_registration": False,
        "nod_noh_label": False,
        "first_seen_claim": None,
        "snapshot_date": snapshot_at,
        "availability_at": availability_at,
        "registry": registry,
        "tld": tld,
        "source_metadata": filtered,
        "whois_personal_fields_discarded": personal_discarded,
        "real_mode": real_mode,
        "license_status": license_status,
        "semantics": "NRD registry creation dates only; not NOD/NOH first-observation feeds",
    }
    return DiscoveryObservation(
        source_id=source_id,
        observation_type=NrdObservationType.NEW_REGISTRATION,
        original_entity=domain_raw,
        canonical_entity=identity.canonical_hostname,
        canonical_hostname=identity.canonical_hostname,
        registrable_domain=identity.registrable_domain or "",
        entity_type="domain",
        origin=DiscoveryOrigin.INDEPENDENT_OBSERVATION,
        source_record_id=source_record_id,
        observed_at=snapshot_at,
        availability_at=availability_at,
        collected_at=None,
        freshness=Freshness.CURRENT,
        provenance=Provenance.PROVIDER_REPORTED,
        outcome=CollectionOutcome.SUCCESS_WITH_VALUE,
        snapshot_id=snapshot_id,
        content_fingerprint=hashlib.sha256(fingerprint_input.encode("utf-8")).hexdigest(),
        license_ref=license_ref,
        source_metadata=metadata,
    )


def _record_stats(stats: ParseStats, observation: DiscoveryObservation) -> ParseStats:
    reason = str(observation.source_metadata.get("parse_error", ""))
    if reason == "invalid_name":
        return replace(stats, names_rejected=stats.names_rejected + 1)
    return replace(stats, records_rejected=stats.records_rejected + 1)


def parse_snapshot(
    path: Path,
    *,
    source_id: str = DEFAULT_SOURCE_ID,
    license_ref: str = DEFAULT_LICENSE_REF,
    mode: str = SAMPLE_MODE,
    license_authorization: str | None = None,
    limit: int | None = None,
) -> list[DiscoveryObservation]:
    """Parse a bounded offline sample snapshot into typed observations."""
    check_license(mode, license_ref, license_authorization)
    stats = ParseStats()
    observations: list[DiscoveryObservation] = []
    seen: set[str] = set()
    for index, record in iter_indexed_records(path, limit=limit):
        stats = replace(stats, records_read=stats.records_read + 1)
        observation = transform_record(
            record, index, source_id=source_id, license_ref=license_ref,
            mode=mode, license_authorization=license_authorization,
        )
        if observation.observation_type is NrdObservationType.NEW_REGISTRATION:
            source_record_id = observation.source_record_id
            if source_record_id in seen:
                stats = replace(stats, duplicates_dropped=stats.duplicates_dropped + 1)
                continue
            seen.add(source_record_id)
        else:
            stats = _record_stats(stats, observation)
        observations.append(observation)
    return observation_batch(observations, stats)


def stream_snapshot(
    path: Path,
    output_path: Path,
    *,
    source_id: str = DEFAULT_SOURCE_ID,
    license_ref: str = DEFAULT_LICENSE_REF,
    mode: str = SAMPLE_MODE,
    license_authorization: str | None = None,
    limits: StreamLimits | None = None,
    cancel: Callable[[], bool] | None = None,
    clock: Callable[[], float] = time.monotonic,
    resume_from: Mapping[str, Any] | None = None,
    allow_archives: bool = False,
) -> StreamReport:
    """Bounded, resumable, cancellable ingestion of an arbitrary-size NRD file."""
    check_license(mode, license_ref, license_authorization)

    def transform(record: dict[str, Any], index: int) -> DiscoveryObservation:
        return transform_record(
            record, index, source_id=source_id, license_ref=license_ref,
            mode=mode, license_authorization=license_authorization,
        )

    return ingest_stream(
        path, transform=transform, output_path=output_path, limits=limits,
        cancel=cancel, clock=clock, resume_from=resume_from,
        allow_archives=allow_archives,
    )


__all__ = [
    "DEFAULT_SOURCE_ID", "DEFAULT_LICENSE_REF", "SAMPLE_MODE", "REAL_MODE",
    "NrdObservationType", "LicenseError", "check_license", "iter_records",
    "iter_stream_records", "transform_record", "parse_snapshot", "stream_snapshot",
]
