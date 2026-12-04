"""Leakage audit and exclusion controls for Phish360 trainval."""
from __future__ import annotations

import json
from collections import Counter
from pathlib import Path
from urllib.parse import urlsplit

from .partitioning import PARTITIONS


def _load_previous(manifest_path: str | Path | None) -> tuple[set[str], set[str]]:
    if not manifest_path:
        return set(), set()
    path = Path(manifest_path)
    if not path.exists():
        return set(), set()
    data = json.loads(path.read_text(encoding="utf-8"))
    sample_ids, groups = set(), set()
    for item in data.get("membership") or []:
        if item.get("sample_id"):
            sample_ids.add(str(item["sample_id"]))
        if item.get("group"):
            groups.add(str(item["group"]))
    return sample_ids, groups


def audit(
    rows: list[dict],
    groups: list[str],
    partitions: list[str],
    *,
    previous_manifest: str | Path | None = None,
) -> dict:
    sample_ids = [str(row["sample_id"]) for row in rows]
    domains = [
        str(row.get("domain") or (urlsplit(str(row.get("url") or "")).hostname or "").lower().rstrip("."))
        for row in rows
    ]
    html_hashes = [str(row.get("html_hash") or "") for row in rows]
    labels = [int(row["label"]) for row in rows]

    id_counts = Counter(sample_ids)
    html_counts = Counter(html_hashes)
    domain_counts = Counter(domains)
    group_counts = Counter(groups)
    group_partitions: dict[str, set[str]] = {}
    domain_partitions: dict[str, set[str]] = {}
    for group, domain, partition in zip(groups, domains, partitions, strict=True):
        if partition not in PARTITIONS:
            continue
        group_partitions.setdefault(group, set()).add(partition)
        domain_partitions.setdefault(domain, set()).add(partition)
    cross_partition_groups = sum(1 for values in group_partitions.values() if len(values) > 1)
    cross_partition_domains = sum(1 for values in domain_partitions.values() if len(values) > 1)

    previous_ids, previous_groups = _load_previous(previous_manifest)
    id_overlap = sorted(set(sample_ids) & previous_ids)
    group_overlap = sorted(set(groups) & previous_groups)
    excluded_ids = set(id_overlap)
    excluded_groups = set(group_overlap)

    html_duplicate_groups = {key for key, count in html_counts.items() if key and count > 1}
    exact_url_duplicate_groups = {key for key, count in id_counts.items() if count > 1}
    connected_duplicate_groups = {
        group for group, count in group_counts.items() if count > 1
    }

    return {
        "trainval_records": len(rows),
        "exact_url_duplicate_records": sum(
            count - 1 for count in id_counts.values() if count > 1
        ),
        "exact_html_duplicate_records": sum(
            count - 1 for count in html_counts.values() if count > 1
        ),
        "near_duplicate_connected_groups": len(connected_duplicate_groups),
        "cross_partition_group_overlap": cross_partition_groups,
        "cross_partition_domain_overlap": cross_partition_domains,
        "domain_overlap_records": sum(
            1 for key, count in domain_counts.items() if key and count > 1
        ),
        "previous_development_manifest": str(previous_manifest or ""),
        "previous_development_sample_id_overlap": len(id_overlap),
        "previous_development_group_overlap": len(group_overlap),
        "excluded_sample_ids": id_overlap,
        "excluded_groups": group_overlap,
        "cgo3_development_overlap": "NOT_AVAILABLE_HASHES",
        "visual_dataset_overlap": "NOT_AVAILABLE_SCREENSHOTS",
        "partitions": {
            name: {
                "n": sum(1 for part in partitions if part == name),
                "positive": sum(
                    1 for part, label in zip(partitions, labels, strict=True)
                    if part == name and label == 1
                ),
                "negative": sum(
                    1 for part, label in zip(partitions, labels, strict=True)
                    if part == name and label == 0
                ),
            }
            for name in PARTITIONS
        },
        "limitations": [
            "Previous development overlap uses the available 5,730-row PhreshPhish development manifest.",
            "CGO3 development sample hashes are not available in the repository; no CGO3 content was accessed.",
            "Screenshot perceptual leakage cannot be audited because the encrypted publisher image archive is unavailable.",
            "Simhash distance<=3 is a bounded heuristic, not proof of absence of all near-duplicate leakage.",
        ],
    }


def apply_exclusions(
    sample_ids: list[str], groups: list[str], partitions: list[str], audit_result: dict,
) -> list[str]:
    excluded_ids = set(audit_result.get("excluded_sample_ids") or [])
    excluded_groups = set(audit_result.get("excluded_groups") or [])
    return [
        "excluded" if sample_id in excluded_ids or group in excluded_groups else partition
        for sample_id, group, partition in zip(sample_ids, groups, partitions, strict=True)
    ]
