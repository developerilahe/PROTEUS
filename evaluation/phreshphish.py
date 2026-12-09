"""Offline PhreshPhish Parquet -> JSONL conversion (DDI-02B.1).

This is an intermediate research format, not an EvaluationRecord. Archived HTML
is intentionally excluded and no URL is visited.
"""
from __future__ import annotations

import hashlib
import json
from collections import Counter
from pathlib import Path
from typing import Any, Iterable

FIELDS = ("sha256", "url", "label", "target", "date", "lang", "lang_score")
LABELS = {"phish", "benign"}


class PhreshPhishConversionError(ValueError):
    """Raised when the source shard cannot be converted safely."""


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _normalise_row(row: dict[str, Any], index: int) -> dict[str, Any]:
    missing = [name for name in FIELDS if name not in row]
    if missing:
        raise PhreshPhishConversionError(f"row {index}: missing fields {missing}")
    label = str(row["label"] or "").strip().lower()
    if label not in LABELS:
        raise PhreshPhishConversionError(f"row {index}: unsupported label {label!r}")
    url = str(row["url"] or "").strip()
    if not url:
        raise PhreshPhishConversionError(f"row {index}: empty url")
    record = {name: row[name] for name in FIELDS}
    record["label"] = label
    record["url"] = url
    record["target"] = str(row["target"] or "").strip()
    record["lang"] = str(row["lang"] or "").strip()
    for name in ("sha256",):
        record[name] = str(row[name] or "").strip()
    for name in ("lang_score",):
        value = row[name]
        record[name] = float(value) if value is not None else None
    for name in ("date",):
        record[name] = str(row[name]) if row[name] is not None else None
    return record


def convert_parquet(
    source: str | Path,
    output_jsonl: str | Path,
    metadata_json: str | Path,
    *,
    partition: str = "test",
    rows: Iterable[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Convert a Parquet shard (or supplied rows) into inert JSONL."""
    source_path = Path(source)
    rows_iter = rows
    if rows_iter is None:
        try:
            import pyarrow.parquet as pq  # local optional dependency
        except ImportError as exc:  # pragma: no cover - environment guard
            raise PhreshPhishConversionError("pyarrow is required for Parquet input") from exc
        table = pq.read_table(source_path, columns=list(FIELDS))
        rows_iter = table.to_pylist()

    records: list[dict[str, Any]] = []
    labels: Counter[str] = Counter()
    for index, row in enumerate(rows_iter, 1):
        record = _normalise_row(row, index)
        records.append(record)
        labels[record["label"]] += 1

    out = Path(output_jsonl)
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w", encoding="utf-8", newline="\n") as handle:
        for record in records:
            handle.write(json.dumps(record, ensure_ascii=False, sort_keys=True) + "\n")
    output_checksum = _sha256(out)

    metadata = {
        "source_file": source_path.name,
        "source_sha256": _sha256(source_path) if source_path.is_file() else None,
        "output_file": out.name,
        "output_sha256": output_checksum,
        "record_count": len(records),
        "label_distribution": dict(sorted(labels.items())),
        "partition": partition,
        "excluded_fields": ["html"],
        "format": "phreshphish-jsonl-v1",
    }
    meta_path = Path(metadata_json)
    meta_path.parent.mkdir(parents=True, exist_ok=True)
    meta_path.write_text(json.dumps(metadata, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return metadata
