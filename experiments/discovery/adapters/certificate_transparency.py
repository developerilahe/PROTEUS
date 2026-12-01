"""Offline certificate-transparency snapshot adapter (DIE-05A experiment).

Reads an exported CT log/dataset snapshot (a JSON array of source-shaped
records). No crt.sh or CT log request is made; a URL in a record is inert data.
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import replace
from pathlib import Path
from typing import Any, Iterator

from core.identity import parse_domain_identity, utc_time
from experiments.discovery.adapters import (
    ParseStats,
    RecordRejected,
    failure_observation,
    first_str,
    invalid_name_observation,
    iter_indexed_records,
    iter_source_records,
    normalize_timestamp,
    observation_batch,
)
from experiments.discovery.contracts import (
    CollectionOutcome,
    DiscoveryObservation,
    DiscoveryOrigin,
    Freshness,
    ObservationType,
    Provenance,
)

DEFAULT_SOURCE_ID = "ct_observation"
_FINGERPRINT_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_ENTRY_TYPES = frozenset({"certificate", "precertificate"})


def iter_records(path: Path, *, limit: int | None = None) -> Iterator[dict[str, Any]]:
    """Stream raw CT records in file order without following any URL."""
    yield from iter_source_records(path, limit=limit)


def _read_record(record: dict[str, Any]) -> dict[str, Any]:
    entry_id = first_str(record, "entry_id", "id", "ct_record_id")
    if entry_id is None:
        raise RecordRejected("missing_entry_id", "CT entry id is required")
    log = first_str(record, "log", "dataset", "ct_log", "source")
    if log is None:
        raise RecordRejected("missing_source_log", "source log or dataset is required")

    certificate = record.get("certificate")
    cert = certificate if isinstance(certificate, dict) else record
    entry_type = first_str(record, "entry_type", "certificate_type") or first_str(
        cert, "entry_type", "certificate_type"
    )
    if entry_type is None:
        entry_type = "precertificate" if cert.get("precertificate") is True else "certificate"
    entry_type = entry_type.lower()
    if entry_type not in _ENTRY_TYPES:
        raise RecordRejected("unsupported_entry_type", f"entry type {entry_type!r}")

    fingerprint_raw = cert.get("fingerprint_sha256", cert.get("fingerprint"))
    fingerprint_supplied = fingerprint_raw is not None
    if fingerprint_supplied:
        if not isinstance(fingerprint_raw, str) or not _FINGERPRINT_RE.fullmatch(fingerprint_raw):
            raise RecordRejected("invalid_fingerprint", "fingerprint must be 64 hex characters")
        fingerprint = fingerprint_raw.lower()
    else:
        fingerprint = None

    sans = cert.get("san_entries", cert.get("san", cert.get("subject_alt_names", [])))
    if sans is None:
        sans = []
    if not isinstance(sans, list):
        raise RecordRejected("invalid_san_list", "SAN entries must be a list")

    subject = first_str(cert, "subject_cn", "subject_common_name")
    subject_obj = cert.get("subject")
    if subject is None and isinstance(subject_obj, dict):
        subject = first_str(subject_obj, "CN", "commonName")
    if subject is None and isinstance(subject_obj, str):
        subject = subject_obj

    try:
        not_before = normalize_timestamp(cert.get("not_before", cert.get("valid_from")))
        not_after = normalize_timestamp(cert.get("not_after", cert.get("valid_until")))
        observed_at = normalize_timestamp(record.get("observed_at"))
        availability_at = normalize_timestamp(record.get("availability_at"))
        collected_at = normalize_timestamp(record.get("collected_at"))
    except ValueError as exc:
        raise RecordRejected("invalid_timestamp", str(exc)) from None

    if fingerprint is None:
        fingerprint_payload = json.dumps(
            {
                "entry_type": entry_type,
                "subject": subject,
                "san": [s for s in sans if isinstance(s, str)],
                "not_before": not_before,
                "not_after": not_after,
            },
            sort_keys=True,
        )
        fingerprint = hashlib.sha256(fingerprint_payload.encode("utf-8")).hexdigest()

    explicit_historical = record.get("historical") is True or cert.get("historical") is True
    status = (first_str(record, "status", "freshness") or "").upper()
    explicit_historical = explicit_historical or status in {"HISTORICAL", "STALE"}
    validity_expired = False
    if not_after and observed_at:
        validity_expired = utc_time(not_after) < utc_time(observed_at)
    historical = explicit_historical or validity_expired

    snapshot_id = first_str(record, "snapshot_id")
    license_ref = first_str(record, "license_ref") or "SYNTHETIC_FIXTURE"
    return {
        "entry_id": entry_id,
        "log": log,
        "dataset": first_str(record, "dataset"),
        "entry_type": entry_type,
        "fingerprint": fingerprint,
        "fingerprint_supplied": fingerprint_supplied,
        "subject": subject,
        "sans": sans,
        "not_before": not_before,
        "not_after": not_after,
        "observed_at": observed_at,
        "availability_at": availability_at,
        "collected_at": collected_at,
        "historical": historical,
        "snapshot_id": snapshot_id,
        "license_ref": license_ref,
    }


def _identity_for(name: Any) -> tuple[str, str, str, str, str]:
    """Return (canonical_entity, host, registrable, entity_type, rejection)."""
    if not isinstance(name, str) or not name:
        return "", "", "", "", "invalid_name_type"
    if name.startswith("*."):
        identity = parse_domain_identity(name[2:])
        if not identity.canonical_hostname:
            code = identity.rejection.code.value if identity.rejection else "invalid_wildcard_base"
            return "", "", "", "", code
        # The wildcard is preserved as a wildcard identity. No concrete host is
        # invented from it.
        return "*." + identity.canonical_hostname, "", (identity.registrable_domain or ""), "wildcard", ""
    identity = parse_domain_identity(name)
    if identity.validation.value == "rejected" or not identity.canonical_hostname:
        code = identity.rejection.code.value if identity.rejection else "invalid_name"
        return "", "", "", "", code
    canonical = identity.canonical_hostname
    return canonical, canonical, (identity.registrable_domain or ""), "domain", ""


def parse_snapshot(
    path: Path, *, source_id: str | None = None, limit: int | None = None
) -> list[DiscoveryObservation]:
    """Parse a CT snapshot into bounded, typed, provenance-bearing observations."""
    sid = source_id or DEFAULT_SOURCE_ID
    stats = ParseStats()
    observations: list[DiscoveryObservation] = []
    seen: dict[tuple[Any, ...], DiscoveryObservation] = {}

    for index, record in iter_indexed_records(path, limit=limit):
        stats = replace(stats, records_read=stats.records_read + 1)
        try:
            parsed = _read_record(record)
        except RecordRejected as exc:
            stats = replace(stats, records_rejected=stats.records_rejected + 1)
            observations.append(
                failure_observation(
                    source_id=sid, index=index, reason=exc.reason, detail=exc.detail
                )
            )
            continue

        historical = parsed["historical"]
        origin = (
            DiscoveryOrigin.HISTORICAL_INDEPENDENT_OBSERVATION
            if historical else DiscoveryOrigin.INDEPENDENT_OBSERVATION
        )
        freshness = (
            Freshness.HISTORICAL if historical
            else Freshness.CURRENT if parsed["observed_at"] else Freshness.UNKNOWN
        )
        names: list[tuple[str, Any]] = []
        if parsed["subject"] is not None:
            names.append(("subject", parsed["subject"]))
        names.extend(("san", name) for name in parsed["sans"])
        wildcard_names: list[str] = []
        for _, name in names:
            canonical, _, _, entity_type, rejection = _identity_for(name)
            if entity_type == "wildcard" and not rejection:
                wildcard_names.append(canonical)

        for role, name in names:
            canonical, host, registrable, entity_type, rejection = _identity_for(name)
            if rejection:
                stats = replace(stats, names_rejected=stats.names_rejected + 1)
                observations.append(
                    invalid_name_observation(
                        source_id=sid,
                        index=index,
                        name=name,
                        reason="invalid_name",
                        detail=rejection,
                        source_record_id=parsed["entry_id"],
                    )
                )
                continue
            metadata = {
                "log": parsed["log"],
                "dataset": parsed["dataset"],
                "entry_type": parsed["entry_type"],
                "subject": parsed["subject"],
                "san_entries": [s for s in parsed["sans"] if isinstance(s, str)],
                "wildcard_names": sorted(set(wildcard_names)),
                "name_role": role,
                "not_before": parsed["not_before"],
                "not_after": parsed["not_after"],
                "fingerprint_supplied": parsed["fingerprint_supplied"],
                "historical": historical,
            }
            observation = DiscoveryObservation(
                source_id=sid,
                observation_type=ObservationType.CERTIFICATE,
                original_entity=str(name),
                canonical_entity=canonical,
                canonical_hostname=host,
                registrable_domain=registrable,
                entity_type=entity_type,
                origin=origin,
                upstream_source_id=parsed["log"],
                source_record_id=parsed["entry_id"],
                observed_at=parsed["observed_at"],
                availability_at=parsed["availability_at"],
                collected_at=parsed["collected_at"],
                freshness=freshness,
                provenance=Provenance.PROVIDER_REPORTED,
                outcome=CollectionOutcome.SUCCESS_WITH_VALUE,
                snapshot_id=parsed["snapshot_id"],
                content_fingerprint=parsed["fingerprint"],
                license_ref=parsed["license_ref"],
                source_metadata=metadata,
            )
            key = (
                parsed["fingerprint"], entity_type, canonical,
                parsed["observed_at"], parsed["availability_at"], origin,
            )
            if key in seen:
                stats = replace(stats, duplicates_dropped=stats.duplicates_dropped + 1)
                continue
            seen[key] = observation
            observations.append(observation)

    return observation_batch(observations, stats)


__all__ = ["DEFAULT_SOURCE_ID", "iter_records", "parse_snapshot"]
