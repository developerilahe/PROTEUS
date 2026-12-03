"""Comparison against PROTEUS permutation generation or a supplied baseline.

No approved external baseline was supplied for this task. The default is clearly
labelled a *permutation baseline*, not ground truth: overlap measures set
agreement with PROTEUS's existing candidate generator, not detection accuracy.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Iterable

from core.normalize import to_ascii
from core.permutations import generate

from .filtering import normalize_host, psl_registrable
from .models import CandidateRecord, Query


def _domains_from_payload(payload) -> set[str]:
    values: Iterable = ()
    if isinstance(payload, list):
        values = payload
    elif isinstance(payload, dict):
        for key in ("domains", "records", "candidates", "items"):
            if isinstance(payload.get(key), list):
                values = payload[key]
                break
    out: set[str] = set()
    for item in values:
        if isinstance(item, str):
            domain = normalize_host(item)
        elif isinstance(item, dict):
            domain = normalize_host(str(item.get("domain") or item.get("host") or ""))
        else:
            domain = ""
        if domain:
            out.add(domain)
    return out


def load_baseline(path: str | Path) -> set[str]:
    with Path(path).open("r", encoding="utf-8") as handle:
        payload = json.load(handle)
    domains = _domains_from_payload(payload)
    if not domains:
        raise ValueError("baseline file contains no usable domains")
    return domains


def permutation_baseline(query: Query, *, max_candidates: int = 2000) -> set[str]:
    seed = query.official_domain or query.brand_label
    generated = generate(seed, max_candidates=max_candidates, rank_by_similarity=True)
    owned = set(query.owned_domains)
    out: set[str] = set()
    for candidate in generated:
        domain = to_ascii(candidate.domain).lower()
        if not domain:
            continue
        if psl_registrable(domain) in owned:
            continue
        out.add(domain)
    return out


def compare(
    records: Iterable[CandidateRecord],
    baseline_domains: set[str],
    *,
    baseline_source: str,
    approved: bool,
) -> dict:
    records = list(records)
    alt = {record.domain for record in records}
    overlap = alt & baseline_domains
    alt_only = alt - baseline_domains
    baseline_only = baseline_domains - alt
    union = alt | baseline_domains
    alt_only_records = [record for record in records if record.domain in alt_only]

    by_source: dict[str, int] = {}
    exclusive_by_source: dict[str, int] = {}
    for record in alt_only_records:
        for source in record.sources:
            by_source[source] = by_source.get(source, 0) + 1
        if record.exclusive_source:
            exclusive_by_source[record.exclusive_source] = (
                exclusive_by_source.get(record.exclusive_source, 0) + 1
            )

    return {
        "baseline_source": baseline_source,
        "approved_external_baseline_supplied": approved,
        "note": (
            "Set comparison only. The default baseline is PROTEUS permutation generation, "
            "not an approved ground-truth dataset; recall cannot be inferred."
        ),
        "baseline_count": len(baseline_domains),
        "alternative_count": len(alt),
        "overlap_count": len(overlap),
        "alternative_only_count": len(alt_only),
        "baseline_only_count": len(baseline_only),
        "union_count": len(union),
        "jaccard": round(len(overlap) / len(union), 4) if union else 0.0,
        "alternative_only_pct_of_alternatives": (
            round(100 * len(alt_only) / len(alt), 2) if alt else 0.0
        ),
        "alternative_only_by_source": dict(sorted(by_source.items())),
        "alternative_only_exclusive_by_source": dict(sorted(exclusive_by_source.items())),
        "alternative_only_examples": sorted(alt_only)[:25],
        "overlap_examples": sorted(overlap)[:25],
    }
