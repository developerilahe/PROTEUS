"""Offline external threat-report snapshot adapter (DIE-05A experiment).

A report labels the exact URL or hostname it names. URL-level abuse is never
promoted to a domain-wide verdict, and retracted reports cannot introduce a
discovery.
"""
from __future__ import annotations

from dataclasses import replace
from pathlib import Path
from typing import Any, Iterator

from core.identity import parse_domain_identity, parse_url_identity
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

DEFAULT_SOURCE_ID = "threat_report"
_NON_POSITIVE_VERIFICATIONS = frozenset({"retracted", "false_positive", "invalid"})


def iter_records(path: Path, *, limit: int | None = None) -> Iterator[dict[str, Any]]:
    """Stream raw threat-report records in file order."""
    yield from iter_source_records(path, limit=limit)


def _read_record(record: dict[str, Any]) -> dict[str, Any]:
    report_id = first_str(record, "report_id", "id")
    publisher = first_str(record, "publisher", "publisher_name")
    if report_id is None or publisher is None:
        raise RecordRejected("missing_report_metadata", "report id and publisher are required")
    category = first_str(record, "abuse_category", "category") or "unspecified"
    verification = (first_str(record, "verification_status", "verification") or "unreported").lower()
    upstream_scope = (first_str(record, "scope", "label_scope") or "UNSPECIFIED").upper()
    try:
        published_at = normalize_timestamp(record.get("published_at"))
        observed_at = normalize_timestamp(record.get("observed_at"))
        collected_at = normalize_timestamp(record.get("collected_at"))
    except ValueError as exc:
        raise RecordRejected("invalid_timestamp", str(exc)) from None
    return {
        "report_id": report_id,
        "publisher": publisher,
        "category": category,
        "verification": verification,
        "upstream_scope": upstream_scope,
        "published_at": published_at,
        "observed_at": observed_at,
        "collected_at": collected_at,
        "historical": record.get("historical") is True,
        "snapshot_id": first_str(record, "snapshot_id"),
    }


def parse_snapshot(
    path: Path, *, source_id: str | None = None, limit: int | None = None
) -> list[DiscoveryObservation]:
    """Parse a threat-report snapshot into URL- or host-scoped observations only."""
    sid = source_id or DEFAULT_SOURCE_ID
    stats = ParseStats()
    observations: list[DiscoveryObservation] = []
    seen: set[tuple[Any, ...]] = set()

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

        url_raw = first_str(record, "url")
        host_raw = first_str(record, "hostname") or first_str(record, "host")
        if url_raw:
            url = parse_url_identity(url_raw)
            if not url.canonical_hostname:
                stats = replace(stats, names_rejected=stats.names_rejected + 1)
                observations.append(
                    invalid_name_observation(
                        source_id=sid,
                        index=index,
                        name=url_raw,
                        reason="invalid_url",
                        detail=url.rejection.code.value if url.rejection else "invalid_url",
                        source_record_id=parsed["report_id"],
                    )
                )
                continue
            original_entity = url_raw
            canonical_entity = url.display_url
            canonical_hostname = url.canonical_hostname
            entity_type = "url"
            label_scope = "URL"
        elif host_raw:
            identity = parse_domain_identity(host_raw)
            if not identity.canonical_hostname:
                stats = replace(stats, names_rejected=stats.names_rejected + 1)
                observations.append(
                    invalid_name_observation(
                        source_id=sid,
                        index=index,
                        name=host_raw,
                        reason="invalid_hostname",
                        detail=(
                            identity.rejection.code.value if identity.rejection else "invalid_hostname"
                        ),
                        source_record_id=parsed["report_id"],
                    )
                )
                continue
            original_entity = host_raw
            canonical_entity = identity.canonical_hostname
            canonical_hostname = identity.canonical_hostname
            entity_type = "domain"
            label_scope = "HOST"
        else:
            stats = replace(stats, records_rejected=stats.records_rejected + 1)
            observations.append(
                failure_observation(
                    source_id=sid,
                    index=index,
                    reason="missing_entity",
                    detail="report must name a URL or hostname",
                )
            )
            continue

        host_identity = parse_domain_identity(canonical_hostname)
        historical = parsed["historical"]
        outcome = (
            CollectionOutcome.SUCCESS_WITHOUT_VALUE
            if parsed["verification"] in _NON_POSITIVE_VERIFICATIONS
            else CollectionOutcome.SUCCESS_WITH_VALUE
        )
        observation = DiscoveryObservation(
            source_id=sid,
            observation_type=ObservationType.THREAT_REPORT,
            original_entity=original_entity,
            canonical_entity=canonical_entity,
            canonical_hostname=canonical_hostname,
            registrable_domain=host_identity.registrable_domain or "",
            entity_type=entity_type,
            origin=DiscoveryOrigin.EXTERNAL_THREAT_REPORT,
            upstream_source_id=parsed["publisher"],
            source_record_id=parsed["report_id"],
            observed_at=parsed["observed_at"],
            availability_at=parsed["published_at"],
            collected_at=parsed["collected_at"],
            freshness=(
                Freshness.HISTORICAL if historical
                else Freshness.CURRENT if parsed["observed_at"] else Freshness.UNKNOWN
            ),
            provenance=Provenance.PROVIDER_REPORTED,
            outcome=outcome,
            snapshot_id=parsed["snapshot_id"],
            license_ref="SYNTHETIC_FIXTURE",
            source_metadata={
                "publisher": parsed["publisher"],
                "abuse_category": parsed["category"],
                "verification_status": parsed["verification"],
                "label_scope": label_scope,
                "upstream_scope": parsed["upstream_scope"],
                "scope_clamped": parsed["upstream_scope"] not in {"UNSPECIFIED", label_scope},
                "domain_wide_verdict": False,
                "published_at": parsed["published_at"],
            },
        )
        key = (parsed["report_id"], canonical_entity, label_scope, parsed["observed_at"])
        if key in seen:
            stats = replace(stats, duplicates_dropped=stats.duplicates_dropped + 1)
            continue
        seen.add(key)
        observations.append(observation)

    return observation_batch(observations, stats)


__all__ = ["DEFAULT_SOURCE_ID", "iter_records", "parse_snapshot"]
