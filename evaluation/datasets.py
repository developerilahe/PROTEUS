"""Offline dataset manifest and record loading for DIE-02.

Manifests are credential-free metadata: they carry relative paths and SHA-256
hashes only. Restricted raw records are never downloaded, committed or written
by this module; callers supply an already-approved local directory.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
from pathlib import Path
from typing import Any, Iterable, Sequence

from .contracts import DatasetManifest, EvaluationRecord

MANIFEST_FILENAME = "manifest.json"
_REQUIRED_FIELDS = (
    "dataset_id", "version", "license", "license_evidence",
    "publisher", "observation_period", "source_files",
)
_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_CREDENTIAL_KEY_RE = re.compile(
    r"(password|passwd|secret|token|api[_-]?key|access[_-]?key|credential|"
    r"connection[_-]?string|dsn|database[_-]?url)",
    re.IGNORECASE,
)
_DSN_VALUE_RE = re.compile(
    r"(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://",
    re.IGNORECASE,
)
_RECORD_SUFFIXES = {".json", ".jsonl"}


class DatasetValidationError(ValueError):
    """Raised when a manifest or record set fails closed."""


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _validate_relative_path(value: Any) -> str:
    if not isinstance(value, str) or not value.strip():
        raise DatasetValidationError("source_files entries must be non-empty relative paths")
    path = value.replace("\\", "/")
    if path.startswith("/") or re.match(r"^[A-Za-z]:", path) or ".." in path.split("/"):
        raise DatasetValidationError(f"unsafe source_files path: {value!r}")
    if "\x00" in path:
        raise DatasetValidationError(f"unsafe source_files path: {value!r}")
    return path


def _walk(data: Any) -> Iterable[tuple[str | None, Any]]:
    if isinstance(data, dict):
        for key, value in data.items():
            yield str(key), value
            yield from _walk(value)
    elif isinstance(data, (list, tuple)):
        for value in data:
            yield from _walk(value)


def _reject_credentials(data: dict[str, Any]) -> None:
    for key, value in _walk(data):
        if key and _CREDENTIAL_KEY_RE.search(key):
            raise DatasetValidationError(f"manifest must not contain credential field: {key!r}")
        if isinstance(value, str) and (
            _DSN_VALUE_RE.search(value) or re.search(r"\bNEON_[A-Z0-9_]+\s*=", value)
        ):
            raise DatasetValidationError(
                f"manifest must not contain connection details (near key {key!r})"
            )


def _load_json(path: Path) -> dict[str, Any]:
    if not path.is_file():
        raise DatasetValidationError(f"manifest not found: {path}")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise DatasetValidationError(f"cannot read manifest {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise DatasetValidationError(f"manifest must be a JSON object: {path}")
    return data


def load_manifest(path: str | Path) -> DatasetManifest:
    """Parse and structurally validate a credential-free manifest."""
    path = Path(path)
    data = _load_json(path)
    _reject_credentials(data)
    missing = [name for name in _REQUIRED_FIELDS if name not in data]
    if missing:
        raise DatasetValidationError(f"manifest missing required fields: {', '.join(missing)}")

    entries = data["source_files"]
    if not isinstance(entries, (list, tuple)) or not entries:
        raise DatasetValidationError("manifest source_files must be a non-empty list")
    source_files: list[tuple[str, str]] = []
    seen: set[str] = set()
    for entry in entries:
        if not isinstance(entry, (list, tuple)) or len(entry) != 2:
            raise DatasetValidationError("each source_files entry must be [relative_path, sha256]")
        rel = _validate_relative_path(entry[0])
        digest = entry[1]
        if not isinstance(digest, str) or not _SHA256_RE.fullmatch(digest.strip()):
            raise DatasetValidationError(f"mandatory SHA-256 missing or malformed for {rel!r}")
        if rel in seen:
            raise DatasetValidationError(f"duplicate source_files entry: {rel}")
        seen.add(rel)
        source_files.append((rel, digest.strip().lower()))

    partitions = data.get("partitions", {})
    if not isinstance(partitions, dict) or any(
        not isinstance(key, str) or not isinstance(value, list)
        or not all(isinstance(item, str) for item in value)
        for key, value in partitions.items()
    ):
        raise DatasetValidationError("manifest partitions must map names to lists of ids")
    exclusions = data.get("exclusion_rules", ())
    if not isinstance(exclusions, (list, tuple)) or not all(
        isinstance(item, str) for item in exclusions
    ):
        raise DatasetValidationError("manifest exclusion_rules must be a list of strings")
    dataset_type = str(data.get("dataset_type", "scenario"))
    if dataset_type not in {"scenario", "historical_brand_conditioned"}:
        raise DatasetValidationError(f"unsupported dataset_type: {dataset_type!r}")

    return DatasetManifest(
        dataset_id=str(data["dataset_id"]),
        version=str(data["version"]),
        license=str(data["license"]),
        license_evidence=str(data["license_evidence"]),
        publisher=str(data["publisher"]),
        observation_period=str(data["observation_period"]),
        source_files=tuple(source_files),
        partitions=dict(partitions),
        exclusion_rules=tuple(exclusions),
        notes=str(data.get("notes", "")),
    )


def _coerce_manifest(manifest: str | Path | DatasetManifest) -> tuple[DatasetManifest, Path | None]:
    if isinstance(manifest, DatasetManifest):
        return manifest, None
    path = Path(manifest)
    return load_manifest(path), path.parent


def _safe_source(root: Path, rel: str) -> Path:
    rel = _validate_relative_path(rel)
    base = root.resolve()
    candidate = (root / rel).resolve()
    if not candidate.is_relative_to(base):
        raise DatasetValidationError(f"source file escapes dataset root: {rel!r}")
    return candidate


def validate_manifest(
    manifest: str | Path | DatasetManifest,
    *,
    root: str | Path | None = None,
) -> dict[str, Any]:
    """Verify every declared source file by SHA-256; return a structured report."""
    parsed, manifest_dir = _coerce_manifest(manifest)
    _reject_credentials(parsed.to_dict())
    base = Path(root) if root is not None else (manifest_dir or Path.cwd())
    errors: list[str] = []
    files: list[dict[str, Any]] = []
    for rel, expected in parsed.source_files:
        try:
            path = _safe_source(base, rel)
        except DatasetValidationError as exc:
            errors.append(str(exc))
            continue
        if not path.is_file():
            errors.append(f"missing source file: {rel}")
            continue
        actual = _sha256_file(path)
        verified = actual == expected
        if not verified:
            errors.append(f"SHA-256 mismatch for {rel}: expected {expected}, got {actual}")
        files.append({
            "path": rel,
            "expected_sha256": expected,
            "actual_sha256": actual,
            "bytes": path.stat().st_size,
            "verified": verified,
        })
    return {
        "ok": not errors,
        "dataset_id": parsed.dataset_id,
        "version": parsed.version,
        "root": str(base),
        "files": files,
        "errors": errors,
        "credentials_free": True,
    }


def list_datasets(root: str | Path | None = None) -> list[dict[str, Any]]:
    """List manifest summaries under a local root; absent datasets are not an error."""
    base = Path(root) if root is not None else Path(
        os.environ.get("PROTEUS_EVALUATION_DATASET_ROOT", "datasets")
    )
    if not base.is_dir():
        return []
    paths = set(base.rglob(MANIFEST_FILENAME)) | set(base.rglob(f"*{MANIFEST_FILENAME}"))
    summaries: list[dict[str, Any]] = []
    for path in sorted(paths, key=lambda item: item.as_posix()):
        try:
            parsed = load_manifest(path)
            raw = json.loads(path.read_text(encoding="utf-8"))
            summaries.append({
                "path": str(path),
                "dataset_id": parsed.dataset_id,
                "dataset_type": raw.get("dataset_type", "scenario"),
                "version": parsed.version,
                "license": parsed.license,
                "publisher": parsed.publisher,
                "observation_period": parsed.observation_period,
                "source_files": [rel for rel, _ in parsed.source_files],
                "partitions": parsed.partitions,
                "supported_capabilities": raw.get("supported_capabilities", []),
                "unsupported_capabilities": raw.get("unsupported_capabilities", []),
                "ok": True,
            })
        except DatasetValidationError as exc:
            summaries.append({"path": str(path), "ok": False, "error": str(exc)})
    return summaries


def _read_payloads(path: Path, label: str) -> list[Any]:
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise DatasetValidationError(f"cannot read records {label}: {exc}") from exc
    payloads: list[Any] = []
    if path.suffix.lower() == ".jsonl":
        for line_number, line in enumerate(text.splitlines(), 1):
            if not line.strip():
                continue
            try:
                payloads.append(json.loads(line))
            except json.JSONDecodeError as exc:
                raise DatasetValidationError(
                    f"{label} line {line_number}: invalid JSON: {exc.msg}"
                ) from exc
    else:
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            raise DatasetValidationError(f"{label}: invalid JSON: {exc.msg}") from exc
        if isinstance(data, dict):
            data = data.get("records")
        if not isinstance(data, list):
            raise DatasetValidationError(
                f"{label}: JSON records must be a list or an object with a 'records' list"
            )
        payloads = data
    return payloads


def load_records(
    source: str | Path,
    *,
    manifest: str | Path | DatasetManifest | None = None,
    root: str | Path | None = None,
    partitions: Sequence[str] | None = None,
) -> list[EvaluationRecord]:
    """Load validated records from JSON/JSONL, verifying manifest hashes first."""
    source_path = Path(source)
    parsed: DatasetManifest | None = None
    manifest_dir: Path | None = None
    if manifest is not None:
        parsed, manifest_dir = _coerce_manifest(manifest)

    if not source_path.exists():
        raise DatasetValidationError(f"records path not found: {source_path}")

    if source_path.is_dir():
        if parsed is None:
            embedded = source_path / MANIFEST_FILENAME
            parsed = load_manifest(embedded)
            manifest_dir = source_path
        base = Path(root) if root is not None else (manifest_dir or source_path)
        report = validate_manifest(parsed, root=base)
        if not report["ok"]:
            raise DatasetValidationError("manifest verification failed: " + "; ".join(report["errors"]))
        files = [(_safe_source(base, rel), rel) for rel, _ in parsed.source_files]
    else:
        if parsed is not None:
            base = Path(root) if root is not None else (manifest_dir or source_path.parent)
            report = validate_manifest(parsed, root=base)
            if not report["ok"]:
                raise DatasetValidationError(
                    "manifest verification failed: " + "; ".join(report["errors"])
                )
            declared = {rel.split("/")[-1] for rel, _ in parsed.source_files}
            if source_path.name not in declared:
                raise DatasetValidationError(
                    f"{source_path.name} is not listed in the dataset manifest"
                )
        files = [(source_path, source_path.name)]

    records: list[EvaluationRecord] = []
    for file_path, label in files:
        if file_path.suffix.lower() not in _RECORD_SUFFIXES:
            raise DatasetValidationError(f"unsupported record file type: {label}")
        for index, payload in enumerate(_read_payloads(file_path, label), 1):
            if not isinstance(payload, dict):
                raise DatasetValidationError(f"{label} record {index}: expected a JSON object")
            try:
                records.append(EvaluationRecord(**payload))
            except (TypeError, ValueError) as exc:
                raise DatasetValidationError(
                    f"{label} record {index} rejected: {exc}"
                ) from exc

    if partitions is not None:
        wanted = set(partitions)
        records = [record for record in records if record.partition in wanted]
    return records


def build_manifest(
    source_dir: str | Path,
    *,
    dataset_id: str,
    license: str,
    license_evidence: str,
    publisher: str,
    observation_period: str,
    version: str = "1.0",
    patterns: Sequence[str] = ("*.jsonl", "*.json"),
    partitions: dict[str, list[str]] | None = None,
    exclusion_rules: Sequence[str] = (),
    notes: str = "",
) -> DatasetManifest:
    """Build a manifest from approved local files, computing SHA-256 for each."""
    source = Path(source_dir)
    if not source.is_dir():
        raise DatasetValidationError(f"dataset directory not found: {source}")
    found: set[Path] = set()
    for pattern in patterns:
        found.update(path for path in source.rglob(pattern) if path.is_file())
    ordered = sorted(found, key=lambda path: path.relative_to(source).as_posix())
    if not ordered:
        raise DatasetValidationError(f"no dataset files matched {tuple(patterns)} in {source}")
    source_files = tuple(
        (path.relative_to(source).as_posix(), _sha256_file(path)) for path in ordered
    )
    return DatasetManifest(
        dataset_id=dataset_id,
        version=version,
        license=license,
        license_evidence=license_evidence,
        publisher=publisher,
        observation_period=observation_period,
        source_files=source_files,
        partitions=dict(partitions or {}),
        exclusion_rules=tuple(exclusion_rules),
        notes=notes,
    )
