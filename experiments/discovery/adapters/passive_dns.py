"""Offline passive-DNS snapshot adapter (DIE-05A experiment).

First/last seen are source-local fields. Shared infrastructure is never
treated as evidence of common control, and no global first-seen claim is made.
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

DEFAULT_SOURCE_ID = "passive_dns"


def iter_records(path: Path, *, limit: int | None = None) -> Iterator[dict[str, Any]]:
    """Stream raw passive-DNS records in file order."""
    yield from iter_source_records(path, limit=limit)


def _read_record(record: dict[str, Any]) -> dict[str, Any]:
    hostname = first_str(record, "hostname", "rrname", "name")
    rrtype = first_str(record, "rrtype", "record_type", "type")
    value = first_str(record, "value", "rdata")
    source = first_str(record, "source", "sensor", "feed")
    if hostname is None or rrtype is None or value is None or source is None:
        raise RecordRejected(
            "missing_pdns_fields", "hostname, record type, value and source are required"
        )
    count_raw = record.get("count", 1)
    if isinstance(count_raw, bool) or not isinstance(count_raw, int) or count_raw < 0:
        raise RecordRejected("invalid_count", "count must be a non-negative integer")
    try:
        first_seen = normalize_timestamp(record.get("first_seen"))
        last_seen = normalize_timestamp(record.get("last_seen"))
        collected_at = normalize_timestamp(record.get("collected_at"))
    except ValueError as exc:
        raise RecordRejected("invalid_timestamp", str(exc)) from None
    return {
        "hostname": hostname,
        "rrtype": rrtype.upper(),
        "value": value,
        "source": source,
        "count": count_raw,
        "first_seen": first_seen,
        "last_seen": last_seen,
        "collected_at": collected_at,
        "historical": record.get("historical") is True,
        "snapshot_id": first_str(record, "snapshot_id"),
    }


def parse_snapshot(
    path: Path, *, source_id: str | None = None, limit: int | None = None
) -> list[DiscoveryObservation]:
    """Parse a passive-DNS snapshot into bounded, source-local observations."""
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

        identity = parse_domain_identity(parsed["hostname"])
        if not identity.canonical_hostname:
            stats = replace(stats, names_rejected=stats.names_rejected + 1)
            observations.append(
                invalid_name_observation(
                    source_id=sid,
                    index=index,
                    name=parsed["hostname"],
                    reason="invalid_hostname",
                    detail=(
                        identity.rejection.code.value if identity.rejection else "invalid_hostname"
                    ),
                    source_record_id=parsed["source"],
                )
            )
            continue

        historical = parsed["historical"]
        origin = (
            DiscoveryOrigin.HISTORICAL_INDEPENDENT_OBSERVATION
            if historical else DiscoveryOrigin.INDEPENDENT_OBSERVATION
        )
        observation = DiscoveryObservation(
            source_id=sid,
            observation_type=ObservationType.PASSIVE_DNS,
            original_entity=parsed["hostname"],
            canonical_entity=identity.canonical_hostname,
            canonical_hostname=identity.canonical_hostname,
            registrable_domain=identity.registrable_domain or "",
            entity_type="domain",
            origin=origin,
            upstream_source_id=parsed["source"],
            source_record_id=parsed["source"],
            observed_at=parsed["last_seen"],
            collected_at=parsed["collected_at"],
            freshness=(
                Freshness.HISTORICAL if historical
                else Freshness.CURRENT if parsed["last_seen"] else Freshness.UNKNOWN
            ),
            provenance=Provenance.PROVIDER_REPORTED,
            outcome=CollectionOutcome.SUCCESS_WITH_VALUE,
            snapshot_id=parsed["snapshot_id"],
            license_ref="SYNTHETIC_FIXTURE",
            source_metadata={
                "record_type": parsed["rrtype"],
                "value": parsed["value"],
                "source": parsed["source"],
                "count": parsed["count"],
                "first_seen": parsed["first_seen"],
                "last_seen": parsed["last_seen"],
                "first_seen_scope": "source_local",
                "global_first_seen_claim": False,
                "shared_infrastructure_not_common_control": True,
            },
        )
        key = (
            identity.canonical_hostname, parsed["rrtype"], parsed["value"],
            parsed["source"], parsed["first_seen"], parsed["last_seen"],
        )
        previous = seen.get(key)
        if previous is not None:
            stats = replace(stats, duplicates_dropped=stats.duplicates_dropped + 1)
            if parsed["count"] > int(previous.source_metadata["count"]):
                merged = replace(
                    previous,
                    source_metadata={**previous.source_metadata, "count": parsed["count"]},
                )
                seen[key] = merged
                observations[observations.index(previous)] = merged
            continue
        seen[key] = observation
        observations.append(observation)

    return observation_batch(observations, stats)


__all__ = ["DEFAULT_SOURCE_ID", "iter_records", "parse_snapshot"]
