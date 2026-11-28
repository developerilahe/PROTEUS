"""Deterministic partitions and cross-partition leakage checks (DIE-02)."""
from __future__ import annotations

import hashlib
from collections import defaultdict
from typing import Any, Iterable

from .contracts import EvaluationRecord


def _hash(text: str, salt: str) -> int:
    return int.from_bytes(
        hashlib.sha256(f"{salt}|{text}".encode("utf-8")).digest()[:8], "big"
    )


def assign_partition(
    group_id: str, *, salt: str = "die02-v1", shares: tuple[int, int, int] = (60, 20, 20)
) -> str:
    """Deterministic group-level split: development / validation / heldout."""
    total = sum(shares)
    bucket = _hash(group_id, salt) % total
    if bucket < shares[0]:
        return "development"
    if bucket < shares[0] + shares[1]:
        return "validation"
    return "heldout"


def apply_partitions(
    records: Iterable[EvaluationRecord], *, salt: str = "die02-v1", mode: str = "brand"
) -> list[EvaluationRecord]:
    """Return records with assigned partitions using brand or campaign grouping."""
    from dataclasses import replace

    output = []
    for record in records:
        group = record.brand_id or "unknown-brand"
        if mode == "campaign":
            group = record.campaign_id or group
        partition = assign_partition(group, salt=salt)
        output.append(replace(record, partition=partition))
    return output


def leakage_report(records: Iterable[EvaluationRecord], *, exceptions: Any = None) -> dict:
    """Report cross-partition leakage.

    The default return shape is the frozen DIE-02 four-key view, but ``pass``
    now also rejects prohibited campaign overlap (previously reported only).
    Passing an explicit ``exceptions`` policy opts into the full v2 report.
    """
    full = leakage_report_v2(records, exceptions=exceptions)
    if exceptions is None:
        return {
            key: full[key]
            for key in (
                "duplicate_entities_across_partitions",
                "brands_across_partitions",
                "campaigns_across_partitions",
                "pass",
            )
        }
    return full


LEAKAGE_POLICY_VERSION = "die03-leakage-policy-v1"
EXCEPTION_KEYS = ("duplicate_entities", "brands", "campaigns", "connected_groups")


def _normalize_exceptions(exceptions: Any) -> dict[str, frozenset[str]]:
    """Normalize an explicit exception policy; unknown keys are never ignored."""
    if exceptions is None:
        return {key: frozenset() for key in EXCEPTION_KEYS}
    unknown = set(exceptions) - set(EXCEPTION_KEYS)
    if unknown:
        raise ValueError(f"unknown leakage exception keys: {sorted(unknown)}")
    return {
        key: frozenset(str(value) for value in (exceptions.get(key) or ()))
        for key in EXCEPTION_KEYS
    }


def leakage_report_v2(
    records: Iterable[EvaluationRecord],
    *,
    exceptions: Any = None,
    enforce_connected: bool = True,
    report_unknown: bool = True,
) -> dict:
    """Full DIE-03 leakage policy with explicit exceptions and connected groups.

    Overall ``pass`` rejects canonical duplicates, prohibited brand overlap,
    prohibited campaign overlap and any connected component (joined by shared
    canonical identity, brand or campaign) spanning multiple partitions.
    Unknown groupings are reported, never silently treated as clean.
    """
    items = list(records)
    policy = _normalize_exceptions(exceptions)
    by_entity: dict[str, set[str]] = defaultdict(set)
    by_brand: dict[str, set[str]] = defaultdict(set)
    by_campaign: dict[str, set[str]] = defaultdict(set)
    unknown_ids: list[str] = []
    for record in items:
        by_entity[record.canonical_entity].add(record.partition)
        if record.brand_id:
            by_brand[record.brand_id].add(record.partition)
        if record.campaign_id:
            by_campaign[record.campaign_id].add(record.partition)
        if not record.brand_id and not record.campaign_id:
            unknown_ids.append(record.record_id)

    def _overlap(index: dict[str, set[str]], key: str) -> list[str]:
        return sorted(
            name for name, partitions in index.items()
            if len(partitions) > 1 and name not in policy[key]
        )

    entity_overlap = _overlap(by_entity, "duplicate_entities")
    brand_overlap = _overlap(by_brand, "brands")
    campaign_overlap = _overlap(by_campaign, "campaigns")

    connected_overlap: list[str] = []
    if enforce_connected and items:
        parent = list(range(len(items)))

        def find(node: int) -> int:
            while parent[node] != node:
                parent[node] = parent[parent[node]]
                node = parent[node]
            return node

        def union(left: int, right: int) -> None:
            left_root, right_root = find(left), find(right)
            if left_root != right_root:
                parent[right_root] = left_root

        identities: dict[tuple[str, str], int] = {}
        for index, record in enumerate(items):
            for field_name, value in (
                ("canonical_entity", record.canonical_entity),
                ("brand", record.brand_id),
                ("campaign", record.campaign_id),
            ):
                if not value:
                    continue
                identity = (field_name, value)
                if identity in identities:
                    union(index, identities[identity])
                else:
                    identities[identity] = index

        partitions_by_root: dict[int, set[str]] = defaultdict(set)
        ids_by_root: dict[int, list[str]] = defaultdict(list)
        for index, record in enumerate(items):
            root = find(index)
            partitions_by_root[root].add(record.partition)
            ids_by_root[root].append(record.record_id)
        connected_overlap = sorted(
            min(ids_by_root[root])
            for root, partitions in partitions_by_root.items()
            if len(partitions) > 1 and min(ids_by_root[root]) not in policy["connected_groups"]
        )

    report: dict[str, Any] = {
        "duplicate_entities_across_partitions": entity_overlap,
        "brands_across_partitions": brand_overlap,
        "campaigns_across_partitions": campaign_overlap,
        "connected_groups_across_partitions": connected_overlap,
        "unknown_grouping": (
            {
                "record_ids": sorted(unknown_ids),
                "count": len(unknown_ids),
                "note": "records without brand or campaign identity cannot be group-enforced",
            }
            if report_unknown
            else None
        ),
        "exceptions_applied": {key: sorted(value) for key, value in policy.items() if value},
        "policy_version": LEAKAGE_POLICY_VERSION,
        "pass": not (
            entity_overlap or brand_overlap or campaign_overlap or connected_overlap
        ),
    }
    return report
