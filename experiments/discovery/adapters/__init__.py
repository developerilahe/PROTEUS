"""Offline, source-shaped DIE-05A discovery adapters (experimental only).

These helpers read already-exported JSON snapshots from disk. There is no
provider client, network call, credential, URL fetch or archive extraction in
this package. Nothing here is imported by production code.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Iterable, Iterator

from core.identity import utc_time
from experiments.discovery.contracts import (
    CollectionOutcome,
    DiscoveryObservation,
    DiscoveryOrigin,
    Freshness,
    ObservationType,
    Provenance,
)

MAX_SNAPSHOT_BYTES = 4 * 1024 * 1024
MAX_RECORD_BYTES = 256 * 1024
MAX_RECORDS = 10_000
MAX_DEPTH = 16
MAX_CONTAINER_ITEMS = 5_000
MAX_STRING_CHARS = 8_192

_READ_CHUNK_BYTES = 64 * 1024
_TRIM_THRESHOLD = 64 * 1024
_WS = " \t\r\n"
_ARCHIVE_SUFFIXES = frozenset({".gz", ".zip", ".tar", ".tgz", ".bz2", ".xz", ".7z", ".rar"})


class SnapshotParseError(ValueError):
    """The snapshot cannot be interpreted as a bounded JSON record list."""


class SnapshotLimitError(SnapshotParseError):
    """A declared resource bound was exceeded; nothing is silently truncated."""


class RecordRejected(Exception):
    """A single source record is rejected; the rest of the snapshot still parses."""

    def __init__(self, reason: str, detail: str) -> None:
        super().__init__(f"{reason}: {detail}")
        self.reason = reason
        self.detail = detail


@dataclass(frozen=True, slots=True)
class ParseStats:
    """Explicit accounting for what a bounded parse accepted and rejected."""

    records_read: int = 0
    records_rejected: int = 0
    names_rejected: int = 0
    duplicates_dropped: int = 0
    observations_emitted: int = 0

    @property
    def parse_errors(self) -> int:
        return self.records_rejected + self.names_rejected


class ObservationBatch(list):
    """A plain list of observations carrying its per-snapshot parse accounting."""

    def __init__(self, observations: Iterable[DiscoveryObservation], *, stats: ParseStats) -> None:
        super().__init__(observations)
        self.stats = stats


def observation_batch(
    observations: list[DiscoveryObservation], stats: ParseStats
) -> ObservationBatch:
    return ObservationBatch(observations, stats=replace(stats, observations_emitted=len(observations)))


def _validate_shape(value: Any, depth: int = 0) -> None:
    if isinstance(value, str):
        if len(value) > MAX_STRING_CHARS:
            raise SnapshotLimitError("string exceeds maximum length")
        return
    if isinstance(value, (list, dict)):
        if depth >= MAX_DEPTH:
            raise SnapshotLimitError("record nesting exceeds maximum depth")
        if len(value) > MAX_CONTAINER_ITEMS:
            raise SnapshotLimitError("container exceeds maximum item count")
        if isinstance(value, list):
            for item in value:
                _validate_shape(item, depth + 1)
        else:
            for key, item in value.items():
                if not isinstance(key, str) or len(key) > MAX_STRING_CHARS:
                    raise SnapshotLimitError("invalid or oversized object key")
                _validate_shape(item, depth + 1)


def iter_source_records(path: Path, *, limit: int | None = None) -> Iterator[dict[str, Any]]:
    """Incrementally decode a bounded top-level JSON array of object records.

    Records are yielded in file order. Only ``Path.open`` is used; URL strings
    are data, never fetch targets, and compressed archives are refused.
    """
    if limit is not None and (not isinstance(limit, int) or isinstance(limit, bool) or limit < 0):
        raise ValueError("limit must be a non-negative integer or None")
    if limit == 0:
        return
    target = Path(path)
    if target.suffix.lower() in _ARCHIVE_SUFFIXES:
        raise SnapshotParseError("archive snapshots are not supported")
    size = target.stat().st_size
    if size > MAX_SNAPSHOT_BYTES:
        raise SnapshotLimitError("snapshot exceeds maximum file size")
    if size == 0:
        raise SnapshotParseError("empty snapshot")

    decoder = json.JSONDecoder()
    with target.open("r", encoding="utf-8") as handle:
        buffer = ""
        pos = 0
        eof = False

        def read_more() -> None:
            nonlocal buffer, pos, eof
            chunk = handle.read(_READ_CHUNK_BYTES)
            if chunk:
                buffer = buffer[pos:] + chunk
                pos = 0
            else:
                eof = True

        state = "array"
        need_separator = False
        after_comma = False
        emitted = 0
        while True:
            if state == "array":
                if pos >= len(buffer) and not eof:
                    read_more()
                    continue
                while pos < len(buffer) and buffer[pos] in _WS:
                    pos += 1
                if pos >= len(buffer):
                    if eof:
                        raise SnapshotParseError("empty JSON document")
                    read_more()
                    continue
                if buffer[pos] != "[":
                    raise SnapshotParseError("top-level JSON array required")
                pos += 1
                state = "value"
                need_separator = False
                after_comma = False
                continue

            if state == "value":
                while pos < len(buffer) and buffer[pos] in _WS:
                    pos += 1
                if pos >= len(buffer):
                    if eof:
                        raise SnapshotParseError("unterminated JSON array")
                    read_more()
                    continue
                char = buffer[pos]
                if need_separator:
                    if char == "]":
                        pos += 1
                        state = "done"
                        continue
                    if char != ",":
                        raise SnapshotParseError("expected ',' between JSON array records")
                    pos += 1
                    need_separator = False
                    after_comma = True
                    continue
                if char == "]":
                    if after_comma:
                        raise SnapshotParseError("trailing comma in JSON array")
                    pos += 1
                    state = "done"
                    continue
                if char == ",":
                    raise SnapshotParseError("unexpected ',' in JSON array")
                try:
                    value, end = decoder.raw_decode(buffer, pos)
                except json.JSONDecodeError:
                    if eof:
                        raise SnapshotParseError("malformed JSON record") from None
                    read_more()
                    if len(buffer) - pos > MAX_RECORD_BYTES:
                        raise SnapshotLimitError("record exceeds maximum decoded length")
                    continue
                if len(buffer[pos:end].encode("utf-8")) > MAX_RECORD_BYTES:
                    raise SnapshotLimitError("record exceeds maximum decoded length")
                _validate_shape(value)
                pos = end
                if not isinstance(value, dict):
                    raise SnapshotParseError("each snapshot record must be a JSON object")
                need_separator = True
                after_comma = False
                emitted += 1
                if emitted > MAX_RECORDS:
                    raise SnapshotLimitError("snapshot exceeds maximum record count")
                yield value
                if limit is not None and emitted >= limit:
                    return
                if pos > _TRIM_THRESHOLD:
                    buffer = buffer[pos:]
                    pos = 0
                continue

            while pos < len(buffer) and buffer[pos] in _WS:
                pos += 1
            if pos < len(buffer):
                raise SnapshotParseError("trailing data after JSON array")
            if eof:
                return
            read_more()


def iter_indexed_records(
    path: Path, *, limit: int | None = None
) -> Iterator[tuple[int, dict[str, Any]]]:
    """Yield ``(zero_based_index, record)`` for stable parse-error accounting."""
    for index, record in enumerate(iter_source_records(path, limit=limit)):
        yield index, record


def _failure(
    *,
    source_id: str,
    index: int,
    reason: str,
    detail: str,
    original_entity: str,
    entity_type: str,
    source_record_id: str | None = None,
) -> DiscoveryObservation:
    return DiscoveryObservation(
        source_id=source_id,
        observation_type=ObservationType.FAILURE,
        original_entity=original_entity[:MAX_STRING_CHARS],
        canonical_entity="",
        entity_type=entity_type,
        origin=DiscoveryOrigin.UNKNOWN_ORIGIN,
        source_record_id=source_record_id,
        outcome=CollectionOutcome.FAILED,
        freshness=Freshness.UNKNOWN,
        provenance=Provenance.PROVIDER_REPORTED,
        source_metadata={
            "parse_error": reason,
            "detail": str(detail)[:512],
            "record_index": index,
        },
    )


def failure_observation(
    *, source_id: str, index: int, reason: str, detail: str, source_record_id: str | None = None
) -> DiscoveryObservation:
    """Account for a rejected source record without emitting a positive."""
    return _failure(
        source_id=source_id,
        index=index,
        reason=reason,
        detail=detail,
        original_entity=f"record[{index}]",
        entity_type="record",
        source_record_id=source_record_id,
    )


def invalid_name_observation(
    *,
    source_id: str,
    index: int,
    name: Any,
    reason: str,
    detail: str,
    source_record_id: str | None = None,
) -> DiscoveryObservation:
    """Account for a malformed entity name without inventing a identity."""
    return _failure(
        source_id=source_id,
        index=index,
        reason=reason,
        detail=detail,
        original_entity=str(name),
        entity_type="name",
        source_record_id=source_record_id,
    )


def normalize_timestamp(value: Any) -> str | None:
    """Normalize an explicit ISO-8601 UTC timestamp; reject naive/unknown input."""
    if value is None:
        return None
    if not isinstance(value, str) or not value.strip():
        raise ValueError("timestamp must be an ISO-8601 string with an explicit offset")
    return utc_time(value).isoformat().replace("+00:00", "Z")


def first_str(record: dict[str, Any], *keys: str) -> str | None:
    for key in keys:
        value = record.get(key)
        if isinstance(value, str) and value.strip():
            return value
        if value is not None and not isinstance(value, (str, dict, list, bool)):
            return str(value)
    return None


__all__ = [
    "MAX_SNAPSHOT_BYTES", "MAX_RECORD_BYTES", "MAX_RECORDS", "SnapshotParseError",
    "SnapshotLimitError", "RecordRejected", "ParseStats", "ObservationBatch",
    "observation_batch", "iter_source_records", "iter_indexed_records", "failure_observation",
    "invalid_name_observation", "normalize_timestamp", "first_str",
]
