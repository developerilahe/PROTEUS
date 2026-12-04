import hashlib

import pytest

pytest.importorskip("sklearn")

from experiments.peep04r_bc.partitioning import (
    PARTITIONS, assign_partitions, build_groups, manifest,
)


def _rows():
    rows = []
    for group in range(20):
        domain = f"group{group}.example.com"
        for offset in range(2):
            label = group % 2
            token = hashlib.sha256(f"{group}-{offset}".encode()).hexdigest()
            rows.append({
                "sample_id": f"{group}-{offset}",
                "url": f"https://{domain}/page{offset}",
                "text": " ".join([token, token[::-1], hashlib.sha256(token.encode()).hexdigest()] * 8),
                "html": f"<html>{group}-{offset}</html>",
                "label": label,
                "domain": domain,
                "brand": "brand" if label else "unknown",
            })
    return rows


def test_groups_are_connected_by_domain_and_html():
    rows = _rows()
    groups = build_groups(rows)
    assert len(groups) == len(rows)
    assert groups[0] == groups[1]  # same domain
    assert groups[0] != groups[2]  # different domain


def test_assignment_is_reproducible_and_group_integrity_is_preserved():
    rows = _rows()
    labels = [row["label"] for row in rows]
    groups = build_groups(rows)
    first = assign_partitions(groups, labels)
    second = assign_partitions(groups, labels)
    assert first == second
    assert set(first) <= set(PARTITIONS)
    for group in set(groups):
        assert len({part for part, value in zip(first, groups, strict=True) if value == group}) == 1
    payload = manifest(
        [row["sample_id"] for row in rows], groups, labels, first,
    )
    assert payload["cross_partition_group_overlap"] == 0
    assert sum(item["n"] for item in payload["partitions"].values()) == len(rows)
