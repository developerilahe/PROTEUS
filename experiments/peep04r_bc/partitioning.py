"""Group-aware, leakage-controlled partitions for Phish360 trainval."""
from __future__ import annotations

import hashlib
import re
from collections import defaultdict
from dataclasses import dataclass
from typing import Iterable

from experiments.detection.partitions import digest, fingerprint

PARTITIONS = ("training", "validation", "calibration", "holdout")
RATIOS = {"training": 0.60, "validation": 0.20, "calibration": 0.10, "holdout": 0.10}


def _domain(url: str) -> str:
    from urllib.parse import urlsplit

    host = (urlsplit(url).hostname or "").lower().rstrip(".")
    return ".".join(host.split(".")[-2:])


def build_groups(rows: list[dict]) -> list[str]:
    """Connected groups by domain, exact URL, exact HTML and near-duplicate text."""
    parents = list(range(len(rows)))

    def root(index: int) -> int:
        while parents[index] != index:
            parents[index] = parents[parents[index]]
            index = parents[index]
        return index

    def join(a: int, b: int) -> None:
        a, b = root(a), root(b)
        parents[max(a, b)] = min(a, b)

    seen: dict[str, int] = {}
    buckets: dict[tuple[int, int], list[tuple[int, int]]] = defaultdict(list)
    for index, row in enumerate(rows):
        domain = str(row.get("domain") or _domain(str(row.get("url") or "")))
        keys = [
            "url:" + digest(str(row.get("url") or "")),
            "domain:" + domain,
        ]
        if row.get("html"):
            keys.append("html:" + digest(str(row["html"])))
        normalized = re.sub(r"\s+", " ", str(row.get("text") or "")).strip()
        if normalized:
            keys.append("text:" + digest(normalized))
        for key in keys:
            if key in seen:
                join(index, seen[key])
            else:
                seen[key] = index
        value = fingerprint(normalized)
        if value is not None:
            candidates: set[tuple[int, int]] = set()
            for band in range(4):
                bucket_key = (band, (value >> (16 * band)) & 65535)
                candidates.update(buckets[bucket_key])
            for other, other_value in candidates:
                if (value ^ other_value).bit_count() <= 3:
                    join(index, other)
            for band in range(4):
                bucket_key = (band, (value >> (16 * band)) & 65535)
                buckets[bucket_key].append((index, value))

    members: dict[int, list[str]] = defaultdict(list)
    for index, row in enumerate(rows):
        members[root(index)].append(str(row.get("sample_id") or ""))
    group_id = {
        key: digest("\n".join(sorted(values)))
        for key, values in members.items()
    }
    return [group_id[root(index)] for index in range(len(rows))]


@dataclass(frozen=True)
class GroupRecord:
    group_id: str
    indices: tuple[int, ...]
    positive: int
    negative: int

    @property
    def size(self) -> int:
        return len(self.indices)


def _group_records(groups: list[str], labels: list[int]) -> list[GroupRecord]:
    members: dict[str, list[int]] = defaultdict(list)
    for index, group in enumerate(groups):
        members[group].append(index)
    records = []
    for group, indices in members.items():
        positive = sum(1 for index in indices if labels[index] == 1)
        records.append(GroupRecord(group, tuple(indices), positive, len(indices) - positive))
    return records


def assign_partitions(
    groups: list[str],
    labels: list[int],
    *,
    ratios: dict[str, float] | None = None,
) -> list[str]:
    """Deterministic 10-fold stratified group assignment, then 6/2/1/1 folds.

    The fold membership is label-stratified and never splits a duplicate group.
    Combining whole folds gives approximately 60/20/10/10 without reusing a
    group across partitions.
    """
    import numpy as np
    from sklearn.model_selection import StratifiedGroupKFold

    if len(set(groups)) < 10:
        raise ValueError("at least 10 independent groups are required")
    splitter = StratifiedGroupKFold(n_splits=10, shuffle=True, random_state=42)
    folds = list(splitter.split(np.zeros(len(labels)), np.asarray(labels), np.asarray(groups)))
    result = [""] * len(labels)
    for start, end, name in ((0, 6, "training"), (6, 8, "validation"),
                             (8, 9, "calibration"), (9, 10, "holdout")):
        for fold in range(start, end):
            _, test_indices = folds[fold]
            for index in test_indices:
                result[index] = name
    if any(not value for value in result):
        raise ValueError("partition assignment left an unassigned row")
    return result


def membership_digest(sample_ids: Iterable[str], partitions: Iterable[str], name: str) -> str:
    values = sorted(
        sample_id for sample_id, partition in zip(sample_ids, partitions) if partition == name
    )
    return digest("\n".join(values))


def manifest(
    sample_ids: list[str],
    groups: list[str],
    labels: list[int],
    partitions: list[str],
) -> dict:
    payload: dict = {
        "partitioning": "connected domain + exact URL + exact HTML + exact text + 64-bit simhash distance<=3",
        "group_aware": True,
        "ratios": RATIOS,
        "partitions": {},
        "membership_sha256": {},
    }
    for name in PARTITIONS:
        indices = [index for index, part in enumerate(partitions) if part == name]
        payload["partitions"][name] = {
            "n": len(indices),
            "positive": sum(labels[index] for index in indices),
            "negative": len(indices) - sum(labels[index] for index in indices),
            "groups": len({groups[index] for index in indices}),
        }
        payload["membership_sha256"][name] = membership_digest(sample_ids, partitions, name)
    group_parts: dict[str, set[str]] = {}
    for group, partition in zip(groups, partitions, strict=True):
        if partition in PARTITIONS:
            group_parts.setdefault(group, set()).add(partition)
    payload["cross_partition_group_overlap"] = sum(
        1 for values in group_parts.values() if len(values) > 1
    )
    return payload
