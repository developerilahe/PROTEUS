"""Fail-closed Phish360 trainval access guards.

The publisher test partition is sealed for PEEP-04R-B/C.  No loader, feature
extractor, model, or metric in this package may read it.  The guards are
intentionally conservative: a path containing a ``test`` component is rejected
even if it would otherwise be a legitimate temporary directory.
"""
from __future__ import annotations

import json
import re
import zipfile
from pathlib import Path
from typing import Iterable

TRAINVAL = "trainval"
SEALED = "test"
EXPECTED_TRAINVAL_RECORDS = 7977


class SealedTestAccessError(PermissionError):
    """Raised when a caller tries to touch the sealed publisher test partition."""


class DatasetIntegrityError(ValueError):
    """Raised when the trainval archive/parquet does not match the expected identity."""


_SEALED_COMPONENT = re.compile(r"(^|[\\/])test([\\/]|$)", re.IGNORECASE)


def reject_sealed_path(path: str | Path) -> Path:
    """Reject any path that contains a sealed ``test`` component."""
    resolved = Path(path)
    text = str(resolved).replace("\\", "/")
    if _SEALED_COMPONENT.search(text) or "/test/" in text.lower() or text.lower().endswith("/test"):
        raise SealedTestAccessError(f"sealed publisher test path rejected: {resolved}")
    return resolved


def require_trainval_root(path: str | Path) -> Path:
    """Resolve a trainval root and refuse anything that is not explicitly trainval."""
    root = reject_sealed_path(path).resolve()
    if not root.exists():
        raise FileNotFoundError(root)
    if root.name.lower() != TRAINVAL:
        raise SealedTestAccessError(f"trainval root must be named '{TRAINVAL}': {root}")
    return root


def read_trainval_ids(archive_path: str | Path) -> list[str]:
    """Read only the trainval entry names from the zip central directory.

    The archive is encrypted; this function never opens a member, so no HTML,
    label, URL, or screenshot content is decrypted.  It is used solely to
    isolate trainval rows from the official combined Parquet repair.
    """
    archive = reject_sealed_path(archive_path)
    with zipfile.ZipFile(archive) as zf:
        ids = sorted({
            parts[2]
            for name in zf.namelist()
            if (parts := name.split("/")) and len(parts) == 4
            and parts[0] == "Phish360" and parts[1] == TRAINVAL and parts[3] == ""
        })
    if len(ids) != EXPECTED_TRAINVAL_RECORDS:
        raise DatasetIntegrityError(
            f"expected {EXPECTED_TRAINVAL_RECORDS} trainval ids, found {len(ids)}"
        )
    return ids


def trainval_prefixes(ids: Iterable[str]) -> set[str]:
    """Opaque numeric folder prefixes (P10001, L01562) used by the official Parquet."""
    materialized = [str(item) for item in ids]
    prefixes = {item.split("_", 1)[0] for item in materialized}
    if len(prefixes) != len(materialized):
        raise DatasetIntegrityError("trainval ids are not one-to-one with folder prefixes")
    return prefixes


def write_trainval_ids(ids: Iterable[str], path: str | Path) -> Path:
    target = reject_sealed_path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(sorted(ids)), encoding="utf-8")
    return target


def read_trainval_ids_file(path: str | Path) -> list[str]:
    target = reject_sealed_path(path)
    values = json.loads(target.read_text(encoding="utf-8"))
    if not isinstance(values, list) or len(values) != EXPECTED_TRAINVAL_RECORDS:
        raise DatasetIntegrityError("trainval id file has the wrong shape or size")
    return [str(item) for item in values]
