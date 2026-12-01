"""PEEP-01 reusable benchmark dataset utilities (offline, no network)."""
from __future__ import annotations

import csv
import hashlib
import json
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Iterable


@dataclass
class DatasetManifest:
    dataset_id: str
    source: str
    version: str
    license: str
    sha256: str
    size_bytes: int
    row_count: int
    acquired_at: str
    retention_days: int
    permitted_activities: list[str]
    committed_to_git: bool = False


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def verify_integrity(manifest: DatasetManifest, path: Path) -> bool:
    if not path.exists():
        return False
    if sha256_file(path) != manifest.sha256:
        return False
    if path.stat().st_size != manifest.size_bytes:
        return False
    return True


def read_csv_rows(path: Path) -> list[dict]:
    with open(path, encoding="utf-8", newline="") as f:
        return list(csv.DictReader(f))


def build_partition_manifest(rows: list[dict], key_field: str, test_fraction: float = 0.2,
                            val_fraction: float = 0.1, seed: int = 42) -> dict:
    """Deterministic group-aware partition by a key field (e.g. registrable domain)."""
    import hashlib
    groups = {}
    for r in rows:
        g = r.get(key_field, "")
        groups.setdefault(g, []).append(r)
    group_keys = sorted(groups.keys())
    # deterministic shuffle via hash
    def hsh(g):
        return int(hashlib.sha256((str(seed) + g).encode()).hexdigest(), 16)
    group_keys.sort(key=hsh)
    n = len(group_keys)
    n_test = max(1, int(n * test_fraction))
    n_val = max(1, int(n * val_fraction))
    test_groups = set(group_keys[:n_test])
    val_groups = set(group_keys[n_test:n_test + n_val])
    train_groups = set(group_keys[n_test + n_val:])
    partitions = {"train": [], "val": [], "test": []}
    for g in group_keys:
        bucket = "test" if g in test_groups else ("val" if g in val_groups else "train")
        partitions[bucket].extend(groups[g])
    return {
        "seed": seed,
        "test_fraction": test_fraction,
        "val_fraction": val_fraction,
        "group_field": key_field,
        "counts": {k: len(v) for k, v in partitions.items()},
        "group_counts": {"train": len(train_groups), "val": len(val_groups), "test": len(test_groups)},
        "partitions": partitions,
    }


def overlap_audit(rows_a: list[dict], rows_b: list[dict], key: str = "url") -> dict:
    a = {r.get(key, "") for r in rows_a}
    b = {r.get(key, "") for r in rows_b}
    return {"a_count": len(a), "b_count": len(b), "overlap": len(a & b),
            "a_only": len(a - b), "b_only": len(b - a)}


def feature_availability(rows: list[dict]) -> dict:
    fields = list(rows[0].keys()) if rows else []
    return {"available_fields": fields, "row_count": len(rows)}
