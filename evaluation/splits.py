"""Deterministic partitions and cross-partition leakage checks (DIE-02)."""
from __future__ import annotations

import hashlib
from collections import defaultdict
from typing import Iterable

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


def leakage_report(records: Iterable[EvaluationRecord]) -> dict:
    """Report duplicate canonical entities and group overlap across partitions."""
    by_entity: dict[str, set[str]] = defaultdict(set)
    by_brand: dict[str, set[str]] = defaultdict(set)
    by_campaign: dict[str, set[str]] = defaultdict(set)
    for record in records:
        by_entity[record.canonical_entity].add(record.partition)
        if record.brand_id:
            by_brand[record.brand_id].add(record.partition)
        if record.campaign_id:
            by_campaign[record.campaign_id].add(record.partition)
    entity_overlap = sorted(k for k, v in by_entity.items() if len(v) > 1)
    brand_overlap = sorted(k for k, v in by_brand.items() if len(v) > 1)
    campaign_overlap = sorted(k for k, v in by_campaign.items() if len(v) > 1)
    return {
        "duplicate_entities_across_partitions": entity_overlap,
        "brands_across_partitions": brand_overlap,
        "campaigns_across_partitions": campaign_overlap,
        "pass": not entity_overlap and not brand_overlap,
    }
