"""Group findings by tier with deterministic sorting."""
from __future__ import annotations

from collections import Counter
from typing import Iterable

from .models import Finding, TIER_ORDER


def sort_findings(findings: Iterable[Finding]) -> list[Finding]:
    return sorted(
        findings,
        key=lambda f: (TIER_ORDER[f.tier], -f.score, f.candidate.registrable),
    )


def group_by_tier(findings: Iterable[Finding]) -> dict[str, list[Finding]]:
    grouped: dict[str, list[Finding]] = {t: [] for t in TIER_ORDER}
    for f in sort_findings(findings):
        grouped[f.tier].append(f)
    return grouped


def tier_counts(findings: Iterable[Finding]) -> dict[str, int]:
    counts = Counter(f.tier for f in findings)
    return {t: counts.get(t, 0) for t in TIER_ORDER}


def summarize(findings: Iterable[Finding]) -> dict:
    findings = list(findings)
    return {"total": len(findings), "by_tier": tier_counts(findings)}
