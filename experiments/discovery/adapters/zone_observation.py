"""Offline registry-zone snapshot adapter (DIE-05A experiment).

Zone presence is an observation of current RR owner names, not evidence of
registration recency. Absence from a partially covered snapshot is never
reported as removal.
"""
from __future__ import annotations

from dataclasses import replace
from pathlib import Path
from typing import Any, Iterator

from core.identity import parse_domain_identity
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

DEFAULT_SOURCE_ID = "zone_observation"


def iter_records(path: Path, *, limit: int | None = None) -> Iterator[dict[str, Any]]:
    """Stream raw zone records in file order."""
    yield from iter_source_records(path, limit=limit)


def _coverage(record: dict[str, Any]) -> str:
    value = record.get("coverage")
    if isinstance(value, dict):
        return "COMPLETE" if value.get("complete") is True else "PARTIAL"
    if isinstance(value, bool):
        return "COMPLETE" if value else "PARTIAL"
    if isinstance(value, str):
        normalized = value.strip().upper()
        if normalized in {"COMPLETE", "PARTIAL", "UNKNOWN"}:
            return normalized
    return "UNKNOWN"


def _resource_records(record: dict[str, Any]) -> list[tuple[str, str]]:
    raw = record.get("records", record.get("rrs", []))
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise RecordRejected("invalid_rr_list", "zone records must be a list")
    pairs: list[tuple[str, str]] = []
    for item in raw:
        if isinstance(item, dict):
            rtype = item.get("type", item.get("rrtype"))
            value = item.get("value", item.get("rdata"))
        elif isinstance(item, str):
            parts = item.split(None, 1)
            rtype, value = parts[0], parts[1] if len(parts) > 1 else ""
        else:
            raise RecordRejected("invalid_rr", "RR entry must be an object or string")
        if not isinstance(rtype, str) or not rtype.strip():
            raise RecordRejected("invalid_rr_type", "RR type is required")
        if value is None:
            value = ""
        pairs.append((rtype.strip().upper(), value if isinstance(value, str) else str(value)))
    return pairs


def parse_snapshot(
    path: Path, *, source_id: str | None = None, limit: int | None = None
) -> list[DiscoveryObservation]:
    """Parse a zone snapshot; one observation per canonical RR owner name."""
    sid = source_id or DEFAULT_SOURCE_ID
    stats = ParseStats()
    groups: dict[str, dict[str, Any]] = {}

    for index, record in iter_indexed_records(path, limit=limit):
        stats = replace(stats, records_read=stats.records_read + 1)
        try:
            snapshot_id = first_str(record, "snapshot_id")
            registry = first_str(record, "registry", "registry_operator")
            tld = first_str(record, "tld")
            if snapshot_id is None or registry is None:
                raise RecordRejected("missing_snapshot_metadata", "snapshot id and registry are required")
            owner_raw = first_str(record, "name", "owner_name", "rrname", "domain")
            if owner_raw is None:
                raise RecordRejected("missing_owner_name", "zone RR owner name is required")
            try:
                captured_at = normalize_timestamp(record.get("captured_at", record.get("snapshot_at")))
                collected_at = normalize_timestamp(record.get("collected_at"))
                availability_at = normalize_timestamp(record.get("availability_at"))
            except ValueError as exc:
                raise RecordRejected("invalid_timestamp", str(exc)) from None
            pairs = _resource_records(record)
        except RecordRejected as exc:
            stats = replace(stats, records_rejected=stats.records_rejected + 1)
            observations_holder = groups.setdefault("__rejected__", {"failures": []})
            observations_holder["failures"].append(
                failure_observation(
                    source_id=sid, index=index, reason=exc.reason, detail=exc.detail
                )
            )
            continue

        identity = parse_domain_identity(owner_raw)
        if not identity.canonical_hostname:
            stats = replace(stats, names_rejected=stats.names_rejected + 1)
            holder = groups.setdefault("__rejected__", {"failures": []})
            code = identity.rejection.code.value if identity.rejection else "invalid_name"
            holder["failures"].append(
                invalid_name_observation(
                    source_id=sid,
                    index=index,
                    name=owner_raw,
                    reason="invalid_name",
                    detail=code,
                    source_record_id=snapshot_id,
                )
            )
            continue

        key = identity.canonical_hostname
        group = groups.setdefault(
            key,
            {
                "canonical": key,
                "registrable": identity.registrable_domain or "",
                "snapshot_id": snapshot_id,
                "registry": registry,
                "tld": tld,
                "captured_at": captured_at,
                "collected_at": collected_at,
                "availability_at": availability_at,
                "coverage": _coverage(record),
                "owners": [],
                "registrants": [],
                "rrs": set(),
                "record_types": set(),
                "duplicates": 0,
                "historical": record.get("historical") is True,
            },
        )
        if owner_raw not in group["owners"]:
            group["owners"].append(owner_raw)
        registrant = first_str(record, "owner", "registrant", "registrant_name")
        if registrant and registrant not in group["registrants"]:
            group["registrants"].append(registrant)
        if group["coverage"] != _coverage(record):
            group["coverage"] = "UNKNOWN"
        for pair in pairs:
            if pair in group["rrs"]:
                group["duplicates"] += 1
            else:
                group["rrs"].add(pair)
                group["record_types"].add(pair[0])

    observations: list[DiscoveryObservation] = []
    failures = groups.pop("__rejected__", {}).get("failures", [])
    observations.extend(failures)
    for group in groups.values():
        historical = bool(group["historical"])
        origin = (
            DiscoveryOrigin.HISTORICAL_INDEPENDENT_OBSERVATION
            if historical else DiscoveryOrigin.INDEPENDENT_OBSERVATION
        )
        observations.append(
            DiscoveryObservation(
                source_id=sid,
                observation_type=ObservationType.ZONE_PRESENCE,
                original_entity=group["owners"][0],
                canonical_entity=group["canonical"],
                canonical_hostname=group["canonical"],
                registrable_domain=group["registrable"],
                entity_type="domain",
                origin=origin,
                upstream_source_id=group["registry"],
                source_record_id=group["snapshot_id"],
                observed_at=group["captured_at"],
                availability_at=group["availability_at"],
                collected_at=group["collected_at"],
                freshness=(
                    Freshness.HISTORICAL if historical
                    else Freshness.CURRENT if group["captured_at"] else Freshness.UNKNOWN
                ),
                provenance=Provenance.PROVIDER_REPORTED,
                outcome=CollectionOutcome.SUCCESS_WITH_VALUE,
                snapshot_id=group["snapshot_id"],
                license_ref="SYNTHETIC_FIXTURE",
                source_metadata={
                    "registry": group["registry"],
                    "tld": group["tld"],
                    "owner_names": sorted(set(group["registrants"])),
                    "rr_owner_names": sorted(set(group["owners"])),
                    "record_types": sorted(group["record_types"]),
                    "canonical_registrable_domain": group["registrable"],
                    "rr_count": len(group["rrs"]),
                    "duplicate_rr_count": group["duplicates"],
                    "coverage": group["coverage"],
                    "absence_note": "absence from this snapshot is not evidence of non-registration",
                },
            )
        )
    return observation_batch(observations, stats)


def compare_snapshots(previous_path: Path, current_path: Path) -> dict[str, Any]:
    """Compare observed owner names across two zone snapshots.

    ``newly_appearing`` means observed in the current snapshot but not in the
    previous one; it is never a claim about registration recency. ``removed``
    is only reported when both snapshots explicitly claim complete coverage.
    """
    previous = parse_snapshot(previous_path)
    current = parse_snapshot(current_path)
    previous_names = {
        o.canonical_hostname for o in previous
        if o.observation_type is ObservationType.ZONE_PRESENCE and o.canonical_hostname
    }
    current_names = {
        o.canonical_hostname for o in current
        if o.observation_type is ObservationType.ZONE_PRESENCE and o.canonical_hostname
    }

    def coverage(batch: list[DiscoveryObservation]) -> str:
        for observation in batch:
            if observation.observation_type is ObservationType.ZONE_PRESENCE:
                return str(observation.source_metadata.get("coverage", "UNKNOWN"))
        return "UNKNOWN"

    previous_coverage = coverage(previous)
    current_coverage = coverage(current)
    removed = (
        sorted(previous_names - current_names)
        if previous_coverage == "COMPLETE" and current_coverage == "COMPLETE" else []
    )
    return {
        "present": sorted(previous_names | current_names),
        "newly_appearing": sorted(current_names - previous_names),
        "removed": removed,
        "unchanged": sorted(previous_names & current_names),
        "coverage": {"previous": previous_coverage, "current": current_coverage},
        "note": "newly appearing reflects snapshot presence, not new registration",
    }


__all__ = ["DEFAULT_SOURCE_ID", "iter_records", "parse_snapshot", "compare_snapshots"]
