"""Offline, source-shaped DIE-05A discovery adapters (experimental only).

These helpers read already-exported JSON snapshots from disk. There is no
provider client, network call, credential or URL fetch in this package.
Archives are refused by default; an explicit test-mode opt-in permits bounded,
in-memory extraction of flat data members only. Nothing here is imported by
production code.
"""
from __future__ import annotations

import bz2
import codecs
import gzip
import hashlib
import io
import json
import lzma
import stat
import tarfile
import time
import zipfile
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field, replace
from enum import Enum
from pathlib import Path, PurePosixPath
from typing import Any, Iterable, Iterator

from core.identity import utc_time
from experiments.discovery.budgets import BudgetExceeded, TruncationEvent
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


# ---------------------------------------------------------------------------
# DIE-05B Stage 1: bounded streaming ingestion, archive safety and checkpoints.
#
# The DIE-05A ``MAX_RECORDS`` / ``MAX_SNAPSHOT_BYTES`` constants above remain
# the *per-snapshot* limits of the legacy adapters. The machinery below uses
# different, explicitly configurable limits: a small per-batch limit and a
# separate whole-experiment limit. Batches are flushed to an NDJSON sink, so
# 100k/1M synthetic records never accumulate in memory. No network, provider
# client, download, Neon or production integration is involved.
# ---------------------------------------------------------------------------

STREAM_POLICY_VERSION = "die05b-streaming-v1"
_TEXT_MEMBER_SUFFIXES = frozenset({".json", ".jsonl", ".ndjson"})
_ARCHIVE_BOMBS = frozenset({".7z", ".rar"})


class ArchivePolicyError(SnapshotParseError):
    """An archive was refused by the default-deny policy or failed a safety check."""


class StreamLimitError(SnapshotLimitError):
    """A declared streaming bound was hit; the run must be reported incomplete."""

    def __init__(self, field: str, observed: int | float, limit: int | float) -> None:
        super().__init__(f"{field} exceeded its limit ({observed} > {limit})")
        self.field = field
        self.observed = observed
        self.limit = limit


class CheckpointMismatchError(SnapshotParseError):
    """A resume checkpoint does not match the replayed input prefix."""


class RunStatus(str, Enum):
    """Explicit terminal status; partial work is never reported as COMPLETE."""

    COMPLETE = "COMPLETE"
    INCOMPLETE = "INCOMPLETE"
    CANCELLED = "CANCELLED"
    FAILED = "FAILED"


@dataclass(frozen=True, slots=True)
class StreamLimits:
    """Per-batch limits are deliberately separate from whole-experiment limits."""

    max_records_per_batch: int = 10_000
    max_batch_bytes: int = 4 * 1024 * 1024
    max_record_bytes: int = 256 * 1024
    max_total_records: int = 1_000_000
    max_total_input_bytes: int = 512 * 1024 * 1024
    max_total_output_bytes: int = 512 * 1024 * 1024
    max_runtime_seconds: float = 3600.0
    max_candidates: int = 250
    max_archive_entries: int = 16
    max_archive_compressed_bytes: int = 64 * 1024 * 1024
    max_archive_decompressed_bytes: int = 128 * 1024 * 1024
    max_archive_member_bytes: int = 64 * 1024 * 1024

    def __post_init__(self) -> None:
        integer_fields = (
            "max_records_per_batch", "max_batch_bytes", "max_record_bytes",
            "max_total_records", "max_total_input_bytes", "max_total_output_bytes",
            "max_candidates", "max_archive_entries", "max_archive_compressed_bytes",
            "max_archive_decompressed_bytes", "max_archive_member_bytes",
        )
        for name in integer_fields:
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise ValueError(f"{name} must be a non-negative integer")
        if self.max_runtime_seconds < 0:
            raise ValueError("max_runtime_seconds must be nonnegative")
        if self.max_records_per_batch < 1 or self.max_batch_bytes < 1:
            raise ValueError("per-batch limits must be positive")
        if self.max_records_per_batch > self.max_total_records:
            raise ValueError("per-batch record limit cannot exceed the whole-experiment limit")
        if self.max_batch_bytes > self.max_total_output_bytes:
            raise ValueError("per-batch byte limit cannot exceed the whole-experiment output limit")

    def as_dict(self) -> dict[str, int | float]:
        return {
            "max_records_per_batch": self.max_records_per_batch,
            "max_batch_bytes": self.max_batch_bytes,
            "max_record_bytes": self.max_record_bytes,
            "max_total_records": self.max_total_records,
            "max_total_input_bytes": self.max_total_input_bytes,
            "max_total_output_bytes": self.max_total_output_bytes,
            "max_runtime_seconds": self.max_runtime_seconds,
            "max_candidates": self.max_candidates,
            "max_archive_entries": self.max_archive_entries,
            "max_archive_compressed_bytes": self.max_archive_compressed_bytes,
            "max_archive_decompressed_bytes": self.max_archive_decompressed_bytes,
            "max_archive_member_bytes": self.max_archive_member_bytes,
        }


@dataclass(slots=True)
class StreamAccountant:
    """Consume explicit byte/record/candidate/runtime allowances, never silently."""

    limits: StreamLimits
    clock: Callable[[], float] = time.monotonic
    started_at: float = field(init=False)
    counts: dict[str, int | float] = field(init=False)
    truncations: list[TruncationEvent] = field(init=False)

    def __post_init__(self) -> None:
        self.started_at = self.clock()
        self.counts = {
            "input_bytes": 0, "records": 0, "output_bytes": 0, "batches": 0,
            "candidates": 0, "candidates_dropped": 0, "duplicates_dropped": 0,
            "records_rejected": 0, "names_rejected": 0, "runtime_seconds": 0.0,
        }
        self.truncations = []

    def truncate(self, field_name: str, observed: int | float, limit: int | float, *, once: bool = False) -> None:
        if once and any(event.field == field_name for event in self.truncations):
            return
        self.truncations.append(TruncationEvent(field_name, observed, limit))

    def _consume(self, name: str, amount: int, limit_name: str) -> bool:
        if amount <= 0:
            return True
        limit = getattr(self.limits, limit_name)
        remaining = limit - int(self.counts[name])
        if amount > remaining:
            self.counts[name] = limit
            self.truncate(name, amount, limit, once=True)
            return False
        self.counts[name] = int(self.counts[name]) + amount
        return True

    def add_records(self, count: int = 1) -> bool:
        return self._consume("records", max(0, count), "max_total_records")

    def reserve_output_bytes(self, size: int) -> bool:
        return self._consume("output_bytes", max(0, size), "max_total_output_bytes")

    def add_candidate(self) -> bool:
        """Retention is accounted, not a source-completeness truncation."""
        if int(self.counts["candidates"]) >= self.limits.max_candidates:
            return False
        self.counts["candidates"] = int(self.counts["candidates"]) + 1
        return True

    def check_runtime(self) -> bool:
        elapsed = max(0.0, self.clock() - self.started_at)
        self.counts["runtime_seconds"] = round(elapsed, 6)
        if elapsed > self.limits.max_runtime_seconds:
            self.truncate("runtime_seconds", self.counts["runtime_seconds"],
                          self.limits.max_runtime_seconds, once=True)
            return False
        return True


@dataclass(slots=True)
class StreamCursor:
    """Incremental raw-input accounting and SHA-256 over exactly consumed bytes."""

    input_bytes: int = 0
    records: int = 0
    complete: bool = False
    _hasher: Any = field(default_factory=hashlib.sha256, repr=False, compare=False)

    def consume(self, text: str) -> int:
        encoded = text.encode("utf-8")
        self._hasher.update(encoded)
        self.input_bytes += len(encoded)
        return len(encoded)

    def digest(self) -> str:
        return self._hasher.hexdigest()


@dataclass(frozen=True, slots=True)
class BatchReport:
    index: int
    start_record: int
    end_record: int
    records_read: int
    observations_written: int
    duplicates_dropped: int
    records_rejected: int
    input_bytes: int
    output_bytes: int
    input_sha256: str
    first_source_record_id: str | None
    last_source_record_id: str | None

    def as_dict(self) -> dict[str, Any]:
        return {
            "index": self.index, "start_record": self.start_record,
            "end_record": self.end_record, "records_read": self.records_read,
            "observations_written": self.observations_written,
            "duplicates_dropped": self.duplicates_dropped,
            "records_rejected": self.records_rejected,
            "input_bytes": self.input_bytes, "output_bytes": self.output_bytes,
            "input_sha256": self.input_sha256,
            "first_source_record_id": self.first_source_record_id,
            "last_source_record_id": self.last_source_record_id,
        }


@dataclass(frozen=True, slots=True)
class StreamReport:
    """Terminal status, byte/record accounting, checkpoints and completeness flags."""

    status: RunStatus
    source_complete: bool
    batches: tuple[BatchReport, ...]
    counts: dict[str, int | float]
    truncations: tuple[TruncationEvent, ...]
    errors: tuple[str, ...]
    limits: dict[str, int | float]
    checkpoint: dict[str, Any]
    final_input_sha256: str

    @property
    def complete(self) -> bool:
        return self.status is RunStatus.COMPLETE and self.source_complete and not self.truncations

    @property
    def silently_truncated(self) -> bool:
        return False

    def require_complete(self) -> None:
        if not self.complete:
            raise BudgetExceeded(
                "incomplete DIE-05B run: status=" + self.status.value
                + " truncations=" + ",".join(event.field for event in self.truncations)
            )

    def as_dict(self) -> dict[str, Any]:
        return {
            "policy_version": STREAM_POLICY_VERSION,
            "status": self.status.value,
            "complete": self.complete,
            "source_complete": self.source_complete,
            "silently_truncated": self.silently_truncated,
            "batches": [batch.as_dict() for batch in self.batches],
            "counts": dict(self.counts),
            "truncations": [event.as_dict() for event in self.truncations],
            "errors": list(self.errors),
            "limits": dict(self.limits),
            "checkpoint": dict(self.checkpoint),
            "final_input_sha256": self.final_input_sha256,
        }


def _safe_member_name(name: str) -> str:
    """Flat data-file members only; no traversal, drives, links or executables."""
    if not isinstance(name, str) or not name or "\x00" in name or any(ord(c) < 32 for c in name):
        raise ArchivePolicyError("invalid archive member name")
    if "\\" in name or ":" in name or name.startswith(("/", ".")) or name.startswith("-"):
        raise ArchivePolicyError("unsafe archive member path")
    pure = PurePosixPath(name)
    if pure.is_absolute() or ".." in pure.parts or len(pure.parts) != 1 or name != pure.name:
        raise ArchivePolicyError("archive members must be flat files with safe names")
    if Path(name).suffix.lower() not in _TEXT_MEMBER_SUFFIXES:
        raise ArchivePolicyError("only .json/.jsonl/.ndjson data members are permitted")
    return name


def _check_member_size(name: str, size: int, limits: StreamLimits, total: int) -> int:
    if size < 0 or size > limits.max_archive_member_bytes:
        raise StreamLimitError("archive_member_bytes", size, limits.max_archive_member_bytes)
    total += size
    if total > limits.max_archive_decompressed_bytes:
        raise StreamLimitError("archive_decompressed_bytes", total, limits.max_archive_decompressed_bytes)
    return total


def _read_zip_members(path: Path, limits: StreamLimits) -> list[tuple[str, bytes]]:
    try:
        with zipfile.ZipFile(path) as archive:
            infos = archive.infolist()
            if len(infos) > limits.max_archive_entries:
                raise StreamLimitError("archive_entries", len(infos), limits.max_archive_entries)
            members: list[tuple[str, bytes]] = []
            total = 0
            for info in infos:
                _safe_member_name(info.filename)
                mode = info.external_attr >> 16
                if (
                    info.is_dir() or info.flag_bits & 0x1
                    or stat.S_ISLNK(mode) or stat.S_ISCHR(mode) or stat.S_ISBLK(mode)
                    or stat.S_ISFIFO(mode) or stat.S_ISSOCK(mode) or mode & 0o111
                ):
                    raise ArchivePolicyError("unsafe ZIP member (encrypted, executable or special)")
                total = _check_member_size(info.filename, info.file_size, limits, total)
                with archive.open(info, "r") as stream:
                    data = stream.read(limits.max_archive_member_bytes + 1)
                if len(data) != info.file_size:
                    raise ArchivePolicyError("ZIP member size mismatch")
                members.append((info.filename, data))
            return members
    except (zipfile.BadZipFile, RuntimeError, OSError, EOFError) as exc:
        raise ArchivePolicyError(f"unreadable ZIP archive: {exc}") from None


def _read_tar_members(path: Path, limits: StreamLimits) -> list[tuple[str, bytes]]:
    try:
        with tarfile.open(path, mode="r:*") as archive:
            infos = archive.getmembers()
            if len(infos) > limits.max_archive_entries:
                raise StreamLimitError("archive_entries", len(infos), limits.max_archive_entries)
            members: list[tuple[str, bytes]] = []
            total = 0
            for info in infos:
                _safe_member_name(info.name)
                if not info.isfile() or info.mode & 0o111:
                    raise ArchivePolicyError("unsafe TAR member (not a non-executable regular file)")
                total = _check_member_size(info.name, info.size, limits, total)
                stream = archive.extractfile(info)
                if stream is None:
                    raise ArchivePolicyError("TAR member has no readable payload")
                with stream:
                    data = stream.read(limits.max_archive_member_bytes + 1)
                if len(data) != info.size:
                    raise ArchivePolicyError("TAR member size mismatch")
                members.append((info.name, data))
            return members
    except (tarfile.TarError, OSError, EOFError) as exc:
        raise ArchivePolicyError(f"unreadable TAR archive: {exc}") from None


def _read_single_stream(path: Path, kind: str, limits: StreamLimits) -> list[tuple[str, bytes]]:
    opener = {"gz": gzip.open, "bz2": bz2.open, "xz": lzma.open}[kind]
    chunks: list[bytes] = []
    total = 0
    try:
        with opener(path, "rb") as stream:
            while True:
                chunk = stream.read(min(_READ_CHUNK_BYTES, limits.max_archive_decompressed_bytes + 1 - total))
                if not chunk:
                    break
                total = _check_member_size("snapshot.json", len(chunk), limits, total)
                chunks.append(chunk)
    except (OSError, EOFError, lzma.LZMAError) as exc:
        raise ArchivePolicyError(f"unreadable compressed stream: {exc}") from None
    return [("snapshot.json", b"".join(chunks))]


def read_snapshot_bytes(
    path: Path, *, allow_archives: bool = False, limits: StreamLimits | None = None
) -> bytes:
    """Read a snapshot into memory only for explicit small/archive test paths.

    Archives are refused by default. When explicitly enabled, extraction is
    entirely in-memory: no member is written, executed or followed as a link,
    paths are flat data files only, and both compressed and decompressed sizes
    plus member counts are bounded.
    """
    limits = limits or StreamLimits()
    target = Path(path)
    name = target.name.lower()
    if not any(name.endswith(suffix) for suffix in _ARCHIVE_SUFFIXES):
        return target.read_bytes()
    if not allow_archives:
        raise ArchivePolicyError("archives are refused by default; explicit test-mode opt-in required")
    if any(name.endswith(suffix) for suffix in _ARCHIVE_BOMBS):
        raise ArchivePolicyError("unsupported archive format; no external tools are invoked")
    size = target.stat().st_size
    if size > limits.max_archive_compressed_bytes:
        raise StreamLimitError("archive_compressed_bytes", size, limits.max_archive_compressed_bytes)
    if name.endswith(".zip"):
        members = _read_zip_members(target, limits)
    elif name.endswith((".tar", ".tar.gz", ".tgz", ".tar.bz2", ".tar.xz")):
        members = _read_tar_members(target, limits)
    elif name.endswith((".gz", ".bz2", ".xz")):
        members = _read_single_stream(target, name.rsplit(".", 1)[-1], limits)
    else:  # pragma: no cover - guarded by suffix sets above
        raise ArchivePolicyError("unsupported archive format")
    if len(members) != 1:
        raise ArchivePolicyError("exactly one data member is required for a snapshot")
    return members[0][1]


def iter_json_array_stream(
    path: Path,
    *,
    limits: StreamLimits | None = None,
    cursor: StreamCursor | None = None,
    chunk_bytes: int = _READ_CHUNK_BYTES,
    resume_index: int = 0,
    expected_prefix_sha256: str | None = None,
    allow_archives: bool = False,
) -> Iterator[tuple[int, dict[str, Any]]]:
    """Incrementally decode a JSON array of objects with exact byte accounting.

    Yields ``(zero_based_index, record)`` in file order. Every consumed byte is
    SHA-256 hashed, so a checkpoint can verify a replayed prefix. The reader
    closes only after consuming the array terminator and verifying EOF;
    otherwise ``cursor.complete`` stays False. Archives require the explicit
    test-mode opt-in and pass through the bounded, in-memory safe reader.
    """
    limits = limits or StreamLimits()
    cursor = cursor or StreamCursor()
    if isinstance(chunk_bytes, bool) or not isinstance(chunk_bytes, int) or chunk_bytes < 1:
        raise ValueError("chunk_bytes must be a positive integer")
    if isinstance(resume_index, bool) or not isinstance(resume_index, int) or resume_index < 0:
        raise ValueError("resume_index must be a non-negative integer")
    target = Path(path)
    is_archive = any(target.name.lower().endswith(suffix) for suffix in _ARCHIVE_SUFFIXES)
    data = read_snapshot_bytes(target, allow_archives=allow_archives, limits=limits) if is_archive else None
    if not is_archive:
        size = target.stat().st_size
        if size > limits.max_total_input_bytes:
            raise StreamLimitError("input_bytes", size, limits.max_total_input_bytes)
        if size == 0:
            raise SnapshotParseError("empty snapshot")

    handle = io.BytesIO(data) if data is not None else target.open("rb")
    try:
        decoder = json.JSONDecoder()
        utf8 = codecs.getincrementaldecoder("utf-8")("strict")
        text = ""
        pos = 0
        eof = False

        def advance(chars: int) -> None:
            nonlocal pos
            if chars <= 0:
                return
            consumed = cursor.consume(text[pos:pos + chars])
            if cursor.input_bytes > limits.max_total_input_bytes:
                raise StreamLimitError("input_bytes", cursor.input_bytes, limits.max_total_input_bytes)
            pos += chars

        def read_more() -> None:
            nonlocal text, pos, eof
            remaining = limits.max_total_input_bytes - cursor.input_bytes
            if remaining <= 0:
                raise StreamLimitError("input_bytes", cursor.input_bytes, limits.max_total_input_bytes)
            chunk = handle.read(min(chunk_bytes, remaining))
            if not chunk:
                eof = True
                return
            text = text[pos:] + utf8.decode(chunk)
            pos = 0

        def trim() -> None:
            nonlocal text, pos
            if pos >= _TRIM_THRESHOLD:
                text = text[pos:]
                pos = 0

        state = "array"
        need_separator = False
        after_comma = False
        emitted = 0
        while True:
            if state == "array":
                while pos < len(text) and text[pos] in _WS:
                    advance(1)
                if pos >= len(text):
                    if eof:
                        raise SnapshotParseError("empty JSON document")
                    read_more()
                    continue
                if text[pos] != "[":
                    raise SnapshotParseError("top-level JSON array required")
                advance(1)
                state = "value"
                trim()
                continue

            if state == "value":
                while pos < len(text) and text[pos] in _WS:
                    advance(1)
                if pos >= len(text):
                    if eof:
                        raise SnapshotParseError("unterminated JSON array")
                    read_more()
                    continue
                char = text[pos]
                if need_separator:
                    if char == "]":
                        advance(1)
                        state = "done"
                        continue
                    if char != ",":
                        raise SnapshotParseError("expected ',' between JSON array records")
                    advance(1)
                    need_separator = False
                    after_comma = True
                    trim()
                    continue
                if char == "]":
                    if after_comma:
                        raise SnapshotParseError("trailing comma in JSON array")
                    advance(1)
                    state = "done"
                    continue
                if char == ",":
                    raise SnapshotParseError("unexpected ',' in JSON array")
                try:
                    value, end = decoder.raw_decode(text, pos)
                except json.JSONDecodeError:
                    if eof:
                        raise SnapshotParseError("malformed JSON record") from None
                    read_more()
                    pending_bytes = len(text[pos:].encode("utf-8"))
                    if pending_bytes > limits.max_record_bytes:
                        raise StreamLimitError("record_bytes", pending_bytes, limits.max_record_bytes)
                    continue
                record_bytes = len(text[pos:end].encode("utf-8"))
                if record_bytes > limits.max_record_bytes:
                    raise StreamLimitError("record_bytes", record_bytes, limits.max_record_bytes)
                _validate_shape(value)
                if not isinstance(value, dict):
                    raise SnapshotParseError("each snapshot record must be a JSON object")
                advance(end - pos)
                need_separator = True
                after_comma = False
                emitted += 1
                cursor.records = emitted
                if emitted > limits.max_total_records:
                    raise StreamLimitError("records", emitted, limits.max_total_records)
                if emitted == resume_index and expected_prefix_sha256 is not None:
                    if cursor.digest() != expected_prefix_sha256:
                        raise CheckpointMismatchError("checkpoint hash does not match replayed prefix")
                if emitted > resume_index:
                    yield emitted - 1, value
                trim()
                continue

            while pos < len(text) and text[pos] in _WS:
                advance(1)
            if pos < len(text):
                raise SnapshotParseError("trailing data after JSON array")
            if not eof:
                read_more()
                continue
            tail = utf8.decode(b"", final=True)
            if tail:
                raise SnapshotParseError("invalid trailing UTF-8")
            cursor.complete = True
            return
    finally:
        handle.close()


def _observation_order_key(observation: DiscoveryObservation) -> tuple[str, str, str, str]:
    """Documented deterministic order: entity, source id, time, observation type."""
    return (
        observation.canonical_entity,
        observation.source_record_id or "",
        observation.observed_at or "",
        str(getattr(observation.observation_type, "value", observation.observation_type)),
    )


def _encode_observation(observation: DiscoveryObservation) -> bytes:
    line = json.dumps(
        observation.to_dict(), sort_keys=True, ensure_ascii=True, separators=(",", ":")
    )
    return (line + "\n").encode("utf-8")


def _stable_id_digest(value: str) -> bytes:
    return hashlib.blake2b(value.encode("utf-8"), digest_size=16).digest()


def ingest_stream(
    path: Path,
    *,
    transform: Callable[[dict[str, Any], int], DiscoveryObservation | None],
    output_path: Path,
    limits: StreamLimits | None = None,
    cancel: Callable[[], bool] | None = None,
    clock: Callable[[], float] = time.monotonic,
    resume_from: Mapping[str, Any] | None = None,
    allow_archives: bool = False,
) -> StreamReport:
    """Stream source records through ``transform`` into a bounded NDJSON sink.

    Batches are flushed with deterministic canonical ordering. Duplicate stable
    source record ids are dropped across batch boundaries (first occurrence
    wins). Every batch ends with a hash/offset checkpoint. Cancellation, limits
    and malformed input produce explicit INCOMPLETE/CANCELLED/FAILED reports;
    ``source_complete`` is True only when the input array reached verified EOF.
    Memory is bounded by the per-batch limits, not by the whole input size.
    """
    limits = limits or StreamLimits()
    resume_index = 0
    expected_prefix: str | None = None
    if resume_from is not None:
        if resume_from.get("policy_version") != STREAM_POLICY_VERSION:
            raise ValueError("checkpoint policy_version does not match this streaming run")
        resume_index = int(resume_from.get("records_consumed", 0))
        expected_prefix = resume_from.get("input_sha256")
        if resume_index < 0:
            raise ValueError("checkpoint records_consumed must be nonnegative")

    accountant = StreamAccountant(limits, clock=clock)
    cursor = StreamCursor()
    batches: list[BatchReport] = []
    errors: list[str] = []
    seen_ids: set[bytes] = set()
    retained_candidates: set[bytes] = set()
    pending: list[tuple[DiscoveryObservation, bytes]] = []
    pending_bytes = 0
    pending_records = 0
    pending_start = resume_index + 1
    batch_records_read = 0
    batch_duplicates = 0
    batch_rejected = 0
    first_id: str | None = None
    last_id: str | None = None
    status = RunStatus.COMPLETE
    boundary_records = resume_index
    boundary_digest = cursor.digest()
    boundary_input_bytes = cursor.input_bytes

    output = Path(output_path)
    handle = output.open("ab" if resume_from is not None else "wb")

    def flush() -> bool:
        nonlocal pending, pending_bytes, pending_records, pending_start, first_id, last_id
        nonlocal batch_records_read, batch_duplicates, batch_rejected, status
        nonlocal boundary_records, boundary_digest, boundary_input_bytes
        if pending:
            size = pending_bytes
            if not accountant.reserve_output_bytes(size):
                status = RunStatus.INCOMPLETE
                return False
            if not accountant.check_runtime():
                status = RunStatus.INCOMPLETE
                return False
            ordered = sorted(pending, key=lambda item: _observation_order_key(item[0]))
            for _observation, line in ordered:
                handle.write(line)
            handle.flush()
            accountant.counts["batches"] = accountant.counts["batches"] + 1
            batches.append(BatchReport(
                index=len(batches),
                start_record=pending_start,
                end_record=cursor.records,
                records_read=batch_records_read,
                observations_written=len(pending),
                duplicates_dropped=batch_duplicates,
                records_rejected=batch_rejected,
                input_bytes=cursor.input_bytes - boundary_input_bytes,
                output_bytes=size,
                input_sha256=cursor.digest(),
                first_source_record_id=first_id,
                last_source_record_id=last_id,
            ))
        boundary_records = cursor.records
        boundary_digest = cursor.digest()
        boundary_input_bytes = cursor.input_bytes
        pending = []
        pending_bytes = 0
        pending_records = 0
        pending_start = cursor.records + 1
        batch_records_read = 0
        batch_duplicates = 0
        batch_rejected = 0
        first_id = None
        last_id = None
        return True

    try:
        records = iter_json_array_stream(
            path, limits=limits, cursor=cursor, resume_index=resume_index,
            expected_prefix_sha256=expected_prefix, allow_archives=allow_archives,
        )
        try:
            for index, record in records:
                if cancel is not None and cancel():
                    status = RunStatus.CANCELLED
                    break
                if not accountant.add_records(1):
                    status = RunStatus.INCOMPLETE
                    break
                if batch_records_read == 0:
                    pending_start = index
                batch_records_read += 1
                observation = transform(record, index)
                if observation is None:
                    accountant.counts["records_rejected"] += 1
                    batch_rejected += 1
                    if batch_records_read >= limits.max_records_per_batch and not flush():
                        break
                    continue
                observation_type = str(
                    getattr(observation.observation_type, "value", observation.observation_type)
                )
                if observation_type == "FAILURE":
                    reason = str(observation.source_metadata.get("parse_error", "invalid_record"))
                    if reason == "invalid_name":
                        accountant.counts["names_rejected"] += 1
                    else:
                        accountant.counts["records_rejected"] += 1
                    batch_rejected += 1
                source_id = observation.source_record_id
                if source_id:
                    key = _stable_id_digest(source_id)
                    if key in seen_ids:
                        accountant.counts["duplicates_dropped"] += 1
                        batch_duplicates += 1
                        if batch_records_read >= limits.max_records_per_batch and not flush():
                            break
                        continue
                    seen_ids.add(key)
                if observation.is_positive_observation:
                    candidate_key = _stable_id_digest(observation.canonical_entity)
                    if candidate_key not in retained_candidates:
                        if accountant.add_candidate():
                            retained_candidates.add(candidate_key)
                        else:
                            accountant.counts["candidates_dropped"] += 1
                line = _encode_observation(observation)
                if pending and pending_bytes + len(line) > limits.max_batch_bytes:
                    if not flush():
                        break
                    batch_records_read = 1
                    pending_start = index
                pending.append((observation, line))
                pending_bytes += len(line)
                pending_records += 1
                if source_id is not None and first_id is None:
                    first_id = source_id
                last_id = source_id
                if batch_records_read >= limits.max_records_per_batch and not flush():
                    break
        except StreamLimitError as exc:
            accountant.truncate(exc.field, exc.observed, exc.limit, once=True)
            status = RunStatus.INCOMPLETE
        except SnapshotParseError as exc:
            errors.append(f"{type(exc).__name__}: {exc}")
            status = RunStatus.FAILED
        accountant.counts["input_bytes"] = cursor.input_bytes
        if status is RunStatus.COMPLETE and not flush():
            status = RunStatus.INCOMPLETE
        elif status is not RunStatus.COMPLETE:
            flush()
        accountant.counts["input_bytes"] = cursor.input_bytes
        accountant.check_runtime()
    finally:
        handle.close()

    checkpoint = {
        "policy_version": STREAM_POLICY_VERSION,
        "records_consumed": boundary_records,
        "input_bytes_consumed": boundary_input_bytes,
        "input_sha256": boundary_digest,
        "final_input_sha256": cursor.digest(),
        "batches_completed": len(batches),
        "last_source_record_id": batches[-1].last_source_record_id if batches else None,
        "candidates_retained": accountant.counts["candidates"],
        "candidates_dropped": accountant.counts["candidates_dropped"],
        "candidate_retention_complete": accountant.counts["candidates_dropped"] == 0,
        "status": status.value,
        "source_complete": cursor.complete,
    }
    return StreamReport(
        status=status,
        source_complete=cursor.complete,
        batches=tuple(batches),
        counts=dict(accountant.counts),
        truncations=tuple(accountant.truncations),
        errors=tuple(errors),
        limits=limits.as_dict(),
        checkpoint=checkpoint,
        final_input_sha256=cursor.digest(),
    )


__all__ = [
    "MAX_SNAPSHOT_BYTES", "MAX_RECORD_BYTES", "MAX_RECORDS", "SnapshotParseError",
    "SnapshotLimitError", "RecordRejected", "ParseStats", "ObservationBatch",
    "observation_batch", "iter_source_records", "iter_indexed_records", "failure_observation",
    "invalid_name_observation", "normalize_timestamp", "first_str",
    "STREAM_POLICY_VERSION", "ArchivePolicyError", "StreamLimitError",
    "CheckpointMismatchError", "RunStatus", "StreamLimits", "StreamAccountant",
    "StreamCursor", "BatchReport", "StreamReport", "read_snapshot_bytes",
    "iter_json_array_stream", "ingest_stream",
]
