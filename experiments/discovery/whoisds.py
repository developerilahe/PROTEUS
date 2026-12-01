"""Minimal WhoisDS free-NRD adapter for the DIE-05D real-data experiment.

Experimental only: this module reads an ALREADY-ACQUIRED local snapshot. There
is no provider client, download, URL fetch, credential, Neon or production
integration. Raw domain lines never leave the approved temporary directory and
no raw domain is copied into a Git artifact.

Semantics are deliberately narrow:

* The source is a ``domain-names.txt`` list of newly registered domains from
  the free, domain-only WhoisDS product. It is NOT WHOIS/personal data and NOT
  a registration timestamp feed.
* The genuine observation date is the LIST CREATION DATE (2026-11-28). A
  collection timestamp is kept separately; neither is ever promoted to a
  registration timestamp.
* Canonical identity (IDNA, PSL, ICANN/private scopes) is delegated to
  :mod:`core.identity` through :mod:`experiments.discovery.normalization`.
* The observation is a positive independent observation with explicit
  provenance, eligibility, bounded streaming, deduplication, checkpoint/resume
  and resource limits. It is NEVER a threat verdict.
"""
from __future__ import annotations

import hashlib
import io
import json
import time
import zipfile
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Any

from experiments.discovery.adapters import (
    STREAM_POLICY_VERSION,
    BatchReport,
    CheckpointMismatchError,
    RunStatus,
    SnapshotParseError,
    StreamCursor,
    StreamLimitError,
    StreamReport,
)
from experiments.discovery.budgets import TruncationEvent
from experiments.discovery.contracts import (
    AUTHORIZED_LICENSE_STATUSES,
    REAL_MODE,
    THREAT_VERDICT,
    CollectionOutcome,
    DiscoveryObservation,
    DiscoveryOrigin,
    Freshness,
    Provenance,
    observation_eligibility_reasons,
)
from experiments.discovery.normalization import normalize_entity

POLICY_VERSION = "die05d-whoisds-v1"
SOURCE_ID = "whoisds_free_nrd"
DEFAULT_SNAPSHOT_ID = "whoisds-nrd-2026-11-28"
DEFAULT_LICENSE_REF = "WHOISDS_FREE_NRD_REUSE_CLAUSE_2026-11-28"
LICENSE_AUTHORIZATION = "DIE-05D-INTERNAL-RESEARCH-ONLY"
LIST_CREATION_DATE = "2026-11-28"
OBSERVED_AT = "2026-11-28T00:00:00Z"
COLLECTED_AT = "2026-11-29T00:00:00Z"
SNAPSHOT_CUTOFF = "2026-11-29T00:00:00Z"
DATA_CLASSIFICATION = "WHOISDS_FREE_NRD_REAL"
PERMISSION_SCOPE = "INTERNAL_RESEARCH_ONLY"
TRANSFORMATION_VERSION = POLICY_VERSION
LICENSE_STATUS = "AUTHORIZED"

_READ_CHUNK_BYTES = 64 * 1024
_TEXT_MEMBER_SUFFIXES = frozenset({".txt", ".json", ".jsonl", ".ndjson"})
_FORBIDDEN_LINE_CHARS = frozenset(" \t\r\n/\\:@*\"'<>|?&#%" )


class WhoisDSObservationType(str, Enum):
    """Local observation type; the DIE-05A contract has no NRD member."""

    NRD_LISTING = "NRD_LISTING"


class LicenseError(PermissionError):
    """Real mode requires an explicit, owner-supplied license authorization."""


class WhoisDSLimitError(StreamLimitError):
    """A declared DIE-05D stream bound was hit; nothing is silently truncated."""


@dataclass(frozen=True, slots=True)
class WhoisDSLimits:
    """Explicit per-line, whole-snapshot, batch and runtime bounds."""

    max_line_bytes: int = 512
    max_total_lines: int = 100_000
    max_total_input_bytes: int = 104_857_600
    max_batch_lines: int = 10_000
    max_runtime_seconds: float = 600.0
    max_zip_entries: int = 4
    max_zip_member_bytes: int = 104_857_600

    def __post_init__(self) -> None:
        int_fields = (
            "max_line_bytes", "max_total_lines", "max_total_input_bytes",
            "max_batch_lines", "max_zip_entries", "max_zip_member_bytes",
        )
        for name in int_fields:
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise ValueError(f"{name} must be a non-negative integer")
        if self.max_runtime_seconds < 0:
            raise ValueError("max_runtime_seconds must be nonnegative")
        if self.max_line_bytes < 1 or self.max_batch_lines < 1:
            raise ValueError("per-line and per-batch limits must be positive")
        if self.max_batch_lines > self.max_total_lines:
            raise ValueError("batch line limit cannot exceed the whole-snapshot limit")

    def as_dict(self) -> dict[str, int | float]:
        return {
            "max_line_bytes": self.max_line_bytes,
            "max_total_lines": self.max_total_lines,
            "max_total_input_bytes": self.max_total_input_bytes,
            "max_batch_lines": self.max_batch_lines,
            "max_runtime_seconds": self.max_runtime_seconds,
            "max_zip_entries": self.max_zip_entries,
            "max_zip_member_bytes": self.max_zip_member_bytes,
        }


@dataclass(slots=True)
class WhoisDSParseStats:
    """Explicit accounting for a bounded, deduplicated, eligible parse."""

    lines_read: int = 0
    lines_rejected: int = 0
    duplicates_dropped: int = 0
    ineligible_dropped: int = 0
    observations_emitted: int = 0

    def as_dict(self) -> dict[str, int]:
        return {
            "lines_read": self.lines_read,
            "lines_rejected": self.lines_rejected,
            "duplicates_dropped": self.duplicates_dropped,
            "ineligible_dropped": self.ineligible_dropped,
            "observations_emitted": self.observations_emitted,
        }


def check_license(
    mode: str,
    license_ref: str,
    license_authorization: str | None = None,
) -> None:
    """Fail closed in real mode; sample/offline use stays unresolved by default."""
    if mode not in ("offline_sample", REAL_MODE):
        raise ValueError(f"unknown WhoisDS adapter mode: {mode!r}")
    if mode == REAL_MODE:
        if license_authorization != LICENSE_AUTHORIZATION:
            raise LicenseError("real mode requires the DIE-05D license authorization")
        if license_ref in ("UNRESOLVED", "", None):
            raise LicenseError("real mode requires a resolved license_ref")
    if not isinstance(license_ref, str) or not license_ref.strip():
        raise ValueError("license_ref must be a non-empty string")


def _text_stream(path: Path, limits: WhoisDSLimits) -> io.BufferedIOBase | io.BytesIO:
    """Open a bounded local text source. Archives are opened, never executed."""
    target = Path(path)
    if target.suffix.lower() != ".zip":
        size = target.stat().st_size
        if size > limits.max_total_input_bytes:
            raise WhoisDSLimitError("input_bytes", size, limits.max_total_input_bytes)
        if size == 0:
            raise SnapshotParseError("empty WhoisDS snapshot")
        return target.open("rb")
    size = target.stat().st_size
    if size > limits.max_total_input_bytes:
        raise WhoisDSLimitError("input_bytes", size, limits.max_total_input_bytes)
    try:
        with zipfile.ZipFile(target) as archive:
            infos = archive.infolist()
            if len(infos) != 1 or infos[0].is_dir():
                raise SnapshotParseError("exactly one flat text member is required")
            info = infos[0]
            if info.flag_bits & 0x1 or Path(info.filename).name != info.filename:
                raise SnapshotParseError("unsafe ZIP member")
            if Path(info.filename).suffix.lower() not in _TEXT_MEMBER_SUFFIXES:
                raise SnapshotParseError("only flat text data members are permitted")
            if info.file_size > limits.max_zip_member_bytes:
                raise WhoisDSLimitError(
                    "zip_member_bytes", info.file_size, limits.max_zip_member_bytes
                )
            data = archive.read(info)
    except (zipfile.BadZipFile, RuntimeError, OSError, EOFError) as exc:
        raise SnapshotParseError(f"unreadable WhoisDS ZIP: {exc}") from None
    if len(data) != info.file_size or len(data) > limits.max_zip_member_bytes:
        raise SnapshotParseError("ZIP member size mismatch")
    return io.BytesIO(data)


def iter_domain_lines(
    path: Path,
    *,
    limits: WhoisDSLimits | None = None,
    cursor: StreamCursor | None = None,
    resume_index: int = 0,
    expected_prefix_sha256: str | None = None,
    expected_final_sha256: str | None = None,
) -> Iterator[tuple[int, str]]:
    """Yield ``(zero_based_line_index, text)`` with exact byte accounting.

    Every consumed byte is hashed, so a checkpoint can verify a replayed prefix
    and the final digest. Only lines after ``resume_index`` are yielded.
    """
    limits = limits or WhoisDSLimits()
    cursor = cursor or StreamCursor()
    if isinstance(resume_index, bool) or not isinstance(resume_index, int) or resume_index < 0:
        raise ValueError("resume_index must be a non-negative integer")
    handle = _text_stream(Path(path), limits)
    index = 0
    try:
        for raw in handle:
            if len(raw) > limits.max_line_bytes + 2:
                raise WhoisDSLimitError("line_bytes", len(raw), limits.max_line_bytes)
            try:
                text = raw.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise SnapshotParseError(f"non-UTF-8 line {index}: {exc}") from None
            if index == resume_index and expected_prefix_sha256 is not None:
                if cursor.digest() != expected_prefix_sha256:
                    raise CheckpointMismatchError("checkpoint hash does not match replayed prefix")
            cursor.consume(text)
            cursor.records = index + 1
            if cursor.input_bytes > limits.max_total_input_bytes:
                raise WhoisDSLimitError(
                    "input_bytes", cursor.input_bytes, limits.max_total_input_bytes
                )
            if index >= resume_index:
                yield index, text.rstrip("\r\n")
            index += 1
            if index > limits.max_total_lines:
                raise WhoisDSLimitError("lines", index, limits.max_total_lines)
        if not cursor.complete:
            if expected_final_sha256 is not None and cursor.digest() != expected_final_sha256:
                raise CheckpointMismatchError("checkpoint final hash does not match replayed input")
            cursor.complete = True
    finally:
        handle.close()


def _observation_metadata(
    *,
    normalized: Any,
    snapshot_id: str,
    line_index: int,
    license_ref: str,
    license_authorization: str,
) -> dict[str, Any]:
    hosted = (
        normalized.private_registrable_domain
        if normalized.private_registrable_domain
        and normalized.private_registrable_domain != normalized.registrable_domain
        else ""
    )
    return {
        "identity_validation": "VALID",
        "entity_scope": "DOMAIN",
        "input_form": normalized.input_form,
        "canonical_hostname": normalized.canonical_hostname,
        "icann_registrable_domain": normalized.registrable_domain,
        "private_registrable_domain": normalized.private_registrable_domain,
        "hosted_tenant_scope": hosted,
        "public_suffix": normalized.public_suffix,
        "confusable_skeleton": normalized.confusable_skeleton,
        "scripts": sorted(normalized.scripts),
        "list_creation_date": LIST_CREATION_DATE,
        "observation_date_source": "LIST_CREATION_DATE",
        "registration_timestamp_used": False,
        "observation_type": WhoisDSObservationType.NRD_LISTING.value,
        "collection_timestamp": COLLECTED_AT,
        "license_status": LICENSE_STATUS,
        "license_ref": license_ref,
        "license_authorization": license_authorization,
        "data_classification": DATA_CLASSIFICATION,
        "permission_scope": PERMISSION_SCOPE,
        "transformation_version": TRANSFORMATION_VERSION,
        "snapshot_cutoff": SNAPSHOT_CUTOFF,
        "source_line_index": line_index,
        "threat_verdict": THREAT_VERDICT,
    }


def line_to_observation(
    line: str,
    index: int,
    *,
    snapshot_id: str = DEFAULT_SNAPSHOT_ID,
    license_ref: str = DEFAULT_LICENSE_REF,
    license_authorization: str = LICENSE_AUTHORIZATION,
    limits: WhoisDSLimits | None = None,
) -> DiscoveryObservation | None:
    """Project one raw domain line; return ``None`` when safely rejected."""
    limits = limits or WhoisDSLimits()
    check_license(REAL_MODE, license_ref, license_authorization)
    if not line:
        return None
    if len(line.encode("utf-8")) > limits.max_line_bytes:
        return None
    if any(char in _FORBIDDEN_LINE_CHARS for char in line):
        return None
    if not all(char.isalnum() or char in "-." for char in line):
        return None
    normalized = normalize_entity(line)
    if (
        normalized.validation != "valid"
        or normalized.input_form != "domain"
        or normalized.wildcard
        or not normalized.canonical_hostname
        or not normalized.registrable_domain
    ):
        return None
    return DiscoveryObservation(
        source_id=SOURCE_ID,
        observation_type=WhoisDSObservationType.NRD_LISTING,
        original_entity=line,
        canonical_entity=normalized.canonical_hostname,
        canonical_hostname=normalized.canonical_hostname,
        registrable_domain=normalized.registrable_domain,
        entity_type="domain",
        origin=DiscoveryOrigin.INDEPENDENT_OBSERVATION,
        upstream_source_id=snapshot_id,
        source_record_id=f"{snapshot_id}:L{index:07d}",
        observed_at=OBSERVED_AT,
        collected_at=COLLECTED_AT,
        freshness=Freshness.CURRENT,
        provenance=Provenance.PROVIDER_REPORTED,
        outcome=CollectionOutcome.SUCCESS_WITH_VALUE,
        snapshot_id=snapshot_id,
        license_ref=license_ref,
        transformation_version=TRANSFORMATION_VERSION,
        source_metadata=_observation_metadata(
            normalized=normalized, snapshot_id=snapshot_id, line_index=index,
            license_ref=license_ref, license_authorization=license_authorization,
        ),
    )


def eligibility_reasons(
    observation: DiscoveryObservation, *, mode: str = REAL_MODE
) -> tuple[str, ...]:
    """Fail-closed reasons why a WhoisDS observation cannot introduce discovery."""
    reasons = list(observation_eligibility_reasons(observation, mode=mode))
    metadata = dict(observation.source_metadata or {})
    if metadata.get("entity_scope") != "DOMAIN":
        reasons.append("SCOPE_NOT_DOMAIN")
    if metadata.get("identity_validation") != "VALID":
        reasons.append("IDENTITY_VALIDATION_FAILED")
    if metadata.get("registration_timestamp_used") is not False:
        reasons.append("REGISTRATION_TIMESTAMP_MISUSED")
    if metadata.get("observation_date_source") != "LIST_CREATION_DATE":
        reasons.append("OBSERVATION_DATE_SOURCE_INVALID")
    if metadata.get("threat_verdict") != THREAT_VERDICT:
        reasons.append("THREAT_VERDICT_PRESENT")
    if metadata.get("data_classification") != DATA_CLASSIFICATION:
        reasons.append("WRONG_DATA_CLASSIFICATION")
    if metadata.get("permission_scope") != PERMISSION_SCOPE:
        reasons.append("WRONG_PERMISSION_SCOPE")
    if metadata.get("transformation_version") != TRANSFORMATION_VERSION:
        reasons.append("TRANSFORMATION_VERSION_MISMATCH")
    if str(metadata.get("license_status", "")).upper() not in AUTHORIZED_LICENSE_STATUSES:
        reasons.append("LICENSE_NOT_AUTHORIZED")
    return tuple(reasons)


def iter_observations(
    path: Path,
    *,
    limits: WhoisDSLimits | None = None,
    snapshot_id: str = DEFAULT_SNAPSHOT_ID,
    license_ref: str = DEFAULT_LICENSE_REF,
    license_authorization: str = LICENSE_AUTHORIZATION,
    stats: WhoisDSParseStats | None = None,
    resume_index: int = 0,
    expected_prefix_sha256: str | None = None,
    expected_final_sha256: str | None = None,
) -> Iterator[DiscoveryObservation]:
    """Bounded, deduplicated, eligible observation stream over a local snapshot.

    Deduplication is by canonical hostname (first occurrence wins); the stable
    source record id preserves the exact raw line identity. Rejections and
    ineligible records are counted in ``stats`` and never emitted.
    """
    limits = limits or WhoisDSLimits()
    stats = stats if stats is not None else WhoisDSParseStats()
    check_license(REAL_MODE, license_ref, license_authorization)
    cursor = StreamCursor()
    seen: set[bytes] = set()
    for index, line in iter_domain_lines(
        path, limits=limits, cursor=cursor, resume_index=resume_index,
        expected_prefix_sha256=expected_prefix_sha256,
        expected_final_sha256=expected_final_sha256,
    ):
        stats.lines_read += 1
        observation = line_to_observation(
            line, index, snapshot_id=snapshot_id, license_ref=license_ref,
            license_authorization=license_authorization, limits=limits,
        )
        if observation is None:
            stats.lines_rejected += 1
            continue
        key = hashlib.blake2b(
            observation.canonical_hostname.encode("utf-8"), digest_size=16
        ).digest()
        if key in seen:
            stats.duplicates_dropped += 1
            continue
        if eligibility_reasons(observation):
            stats.ineligible_dropped += 1
            continue
        seen.add(key)
        stats.observations_emitted += 1
        yield observation


def _encode_observation(observation: DiscoveryObservation) -> bytes:
    line = json.dumps(
        observation.to_dict(), sort_keys=True, ensure_ascii=True, separators=(",", ":")
    )
    return (line + "\n").encode("utf-8")


def stream_snapshot(
    path: Path,
    output_path: Path,
    *,
    limits: WhoisDSLimits | None = None,
    snapshot_id: str = DEFAULT_SNAPSHOT_ID,
    license_ref: str = DEFAULT_LICENSE_REF,
    license_authorization: str = LICENSE_AUTHORIZATION,
    resume_from: Mapping[str, Any] | None = None,
    cancel: Callable[[], bool] | None = None,
    clock: Callable[[], float] = time.monotonic,
) -> StreamReport:
    """Stream a snapshot into a bounded NDJSON sink with a resume checkpoint."""
    limits = limits or WhoisDSLimits()
    check_license(REAL_MODE, license_ref, license_authorization)
    resume_index = 0
    expected_prefix: str | None = None
    expected_final: str | None = None
    if resume_from is not None:
        if resume_from.get("adapter_policy_version") != POLICY_VERSION:
            raise ValueError("checkpoint adapter_policy_version does not match")
        resume_index = int(resume_from.get("lines_consumed", 0))
        expected_prefix = resume_from.get("input_sha256")
        expected_final = resume_from.get("final_input_sha256")
        if resume_index < 0:
            raise ValueError("checkpoint lines_consumed must be nonnegative")

    started = clock()
    cursor = StreamCursor()
    batches: list[BatchReport] = []
    batch_checkpoints: list[dict[str, Any]] = []
    truncations: list[TruncationEvent] = []
    errors: list[str] = []
    counts = {
        "input_bytes": 0, "lines": 0, "lines_rejected": 0, "duplicates_dropped": 0,
        "ineligible_dropped": 0, "observations_written": 0, "output_bytes": 0,
        "batches": 0, "runtime_seconds": 0.0,
    }
    seen: set[bytes] = set()
    if resume_from is not None:
        restored = resume_from.get("seen_digest_hex", [])
        if isinstance(restored, list):
            for value in restored:
                try:
                    seen.add(bytes.fromhex(value))
                except (ValueError, TypeError):
                    raise ValueError("checkpoint seen_digest_hex contains an invalid digest")
    pending: list[bytes] = []
    pending_bytes = 0
    pending_start = resume_index
    batch_lines = 0
    batch_rejected = 0
    batch_duplicates = 0
    boundary_lines = resume_index
    boundary_bytes = 0
    boundary_digest = cursor.digest()
    first_id: str | None = None
    last_record_id: str | None = None
    status = RunStatus.COMPLETE

    output = Path(output_path)
    handle = output.open("ab" if resume_from is not None else "wb")

    def flush() -> bool:
        nonlocal pending, pending_bytes, pending_start, batch_lines, batch_rejected
        nonlocal batch_duplicates, boundary_lines, boundary_bytes, boundary_digest
        nonlocal first_id, last_record_id
        if pending:
            handle.write(b"".join(pending))
            handle.flush()
            counts["output_bytes"] += pending_bytes
            counts["batches"] += 1
            batches.append(BatchReport(
                index=len(batches),
                start_record=pending_start,
                end_record=cursor.records,
                records_read=batch_lines,
                observations_written=len(pending),
                duplicates_dropped=batch_duplicates,
                records_rejected=batch_rejected,
                input_bytes=cursor.input_bytes - boundary_bytes,
                output_bytes=pending_bytes,
                input_sha256=cursor.digest(),
                first_source_record_id=first_id,
                last_source_record_id=last_record_id,
            ))
            batch_checkpoints.append({
                "adapter_policy_version": POLICY_VERSION,
                "lines_consumed": cursor.records,
                "input_sha256": cursor.digest(),
                "final_input_sha256": None,
                "seen_digest_hex": sorted(value.hex() for value in seen),
                "observations_written": counts["observations_written"],
                "batch_index": len(batches) - 1,
            })
        first_id = None
        boundary_lines = cursor.records
        boundary_bytes = cursor.input_bytes
        boundary_digest = cursor.digest()
        pending = []
        pending_bytes = 0
        pending_start = boundary_lines + 1
        batch_lines = 0
        batch_rejected = 0
        batch_duplicates = 0
        return True

    try:
        lines = iter_domain_lines(
            path, limits=limits, cursor=cursor, resume_index=resume_index,
            expected_prefix_sha256=expected_prefix,
            expected_final_sha256=expected_final,
        )
        try:
            for index, line in lines:
                if cancel is not None and cancel():
                    status = RunStatus.CANCELLED
                    break
                if index >= limits.max_total_lines:
                    truncations.append(TruncationEvent(
                        "lines", index + 1, limits.max_total_lines
                    ))
                    status = RunStatus.INCOMPLETE
                    break
                if batch_lines == 0:
                    pending_start = index
                batch_lines += 1
                counts["lines"] += 1
                observation = line_to_observation(
                    line, index, snapshot_id=snapshot_id, license_ref=license_ref,
                    license_authorization=license_authorization, limits=limits,
                )
                if observation is None:
                    counts["lines_rejected"] += 1
                    batch_rejected += 1
                else:
                    key = hashlib.blake2b(
                        observation.canonical_hostname.encode("utf-8"), digest_size=16
                    ).digest()
                    if key in seen:
                        counts["duplicates_dropped"] += 1
                        batch_duplicates += 1
                    elif eligibility_reasons(observation):
                        counts["ineligible_dropped"] += 1
                        batch_rejected += 1
                    else:
                        seen.add(key)
                        encoded = _encode_observation(observation)
                        if pending and pending_bytes + len(encoded) > limits.max_total_input_bytes:
                            truncations.append(TruncationEvent(
                                "output_bytes", pending_bytes + len(encoded),
                                limits.max_total_input_bytes,
                            ))
                            status = RunStatus.INCOMPLETE
                            break
                        pending.append(encoded)
                        pending_bytes += len(encoded)
                        counts["observations_written"] += 1
                        if first_id is None:
                            first_id = observation.source_record_id
                        last_record_id = observation.source_record_id
                if batch_lines >= limits.max_batch_lines:
                    flush()
        except WhoisDSLimitError as exc:
            truncations.append(TruncationEvent(exc.field, exc.observed, exc.limit))
            status = RunStatus.INCOMPLETE
        except CheckpointMismatchError as exc:
            errors.append(f"CheckpointMismatchError: {exc}")
            status = RunStatus.FAILED
        except SnapshotParseError as exc:
            errors.append(f"{type(exc).__name__}: {exc}")
            status = RunStatus.FAILED
        if status is RunStatus.COMPLETE:
            flush()
        else:
            flush()
    finally:
        handle.close()

    counts["input_bytes"] = cursor.input_bytes
    counts["runtime_seconds"] = round(max(0.0, clock() - started), 6)
    checkpoint = {
        "policy_version": STREAM_POLICY_VERSION,
        "adapter_policy_version": POLICY_VERSION,
        "snapshot_id": snapshot_id,
        "lines_consumed": boundary_lines,
        "input_bytes_consumed": boundary_bytes,
        "input_sha256": boundary_digest,
        "final_input_sha256": cursor.digest(),
        "batch_checkpoints": batch_checkpoints,
        "batches_completed": len(batches),
        "last_source_record_id": last_record_id,
        "observations_written": counts["observations_written"],
        "seen_digest_hex": sorted(value.hex() for value in seen),
        "status": status.value,
        "source_complete": cursor.complete,
    }
    return StreamReport(
        status=status,
        source_complete=cursor.complete,
        batches=tuple(batches),
        counts=counts,
        truncations=tuple(truncations),
        errors=tuple(errors),
        limits=limits.as_dict(),
        checkpoint=checkpoint,
        final_input_sha256=cursor.digest(),
    )


__all__ = [
    "POLICY_VERSION", "SOURCE_ID", "DEFAULT_SNAPSHOT_ID", "DEFAULT_LICENSE_REF",
    "LICENSE_AUTHORIZATION", "LIST_CREATION_DATE", "OBSERVED_AT", "COLLECTED_AT",
    "SNAPSHOT_CUTOFF", "DATA_CLASSIFICATION", "PERMISSION_SCOPE",
    "TRANSFORMATION_VERSION", "WhoisDSObservationType", "LicenseError",
    "WhoisDSLimitError", "WhoisDSLimits", "WhoisDSParseStats", "check_license",
    "iter_domain_lines", "line_to_observation", "eligibility_reasons",
    "iter_observations", "stream_snapshot",
]
