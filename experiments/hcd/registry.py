"""Unified experimental candidate registry and source-neutral ranking.

Reuses the DIE-05A identity contract through core.identity and the existing
brand matcher. A candidate identity is deduplicated while every source
attribution is retained. Source count is never treated as independent
corroboration.
"""
from __future__ import annotations

from collections import Counter
from dataclasses import asdict, dataclass, field
from typing import Any, Iterable, Mapping

from core.identity import parse_domain_identity

PREDICTIVE_GENERATION = "PREDICTIVE_GENERATION"
OBSERVED_DOMAIN = "OBSERVED_DOMAIN"
NRD_OBSERVATION = "NRD_OBSERVATION"
THREAT_INDICATOR = "THREAT_INDICATOR"
RELATED_DOMAIN = "RELATED_DOMAIN"
SOURCE_CATEGORIES = frozenset({
    PREDICTIVE_GENERATION, OBSERVED_DOMAIN, NRD_OBSERVATION,
    THREAT_INDICATOR, RELATED_DOMAIN,
})
NO_THREAT_VERDICT = "NO_THREAT_VERDICT"
POLICY_VERSION = "hcd-registry-v1"


@dataclass(frozen=True, slots=True)
class Attribution:
    source_id: str
    source_category: str
    source_record_id: str
    observed_at: str | None
    acquired_at: str
    match_method: str
    match_explanation: str
    evidence_ref: str
    source_permissions: str
    freshness: str
    registration_evidence: str = "UNKNOWN"
    existence_evidence: str = "UNKNOWN"
    known_threat_status: str = "NOT_ASSESSED"
    replay: bool = False
    threat_category: str = "UNKNOWN"
    display_allowed: bool = True
    retention_days: int = 30

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class HCDBrandCandidate:
    brand_id: str
    canonical_hostname: str
    registrable_domain: str
    attributions: list[Attribution] = field(default_factory=list)
    threat_verdict: str = NO_THREAT_VERDICT

    @property
    def source_categories(self) -> frozenset[str]:
        return frozenset(a.source_category for a in self.attributions)

    @property
    def source_ids(self) -> frozenset[str]:
        return frozenset(a.source_id for a in self.attributions)

    @property
    def independent_lineages(self) -> frozenset[str]:
        return self.source_ids

    @property
    def reported_by_provider(self) -> bool:
        return any(a.source_category == THREAT_INDICATOR for a in self.attributions)

    @property
    def observed(self) -> bool:
        return any(a.source_category != PREDICTIVE_GENERATION for a in self.attributions)

    @property
    def fresh(self) -> bool:
        return any(a.freshness == "CURRENT" for a in self.attributions)

    @property
    def ambiguous(self) -> bool:
        return any("ambiguous" in a.match_explanation.lower() for a in self.attributions)

    def as_dict(self) -> dict[str, Any]:
        return {
            "brand_id": self.brand_id,
            "canonical_hostname": self.canonical_hostname,
            "registrable_domain": self.registrable_domain,
            "source_categories": sorted(self.source_categories),
            "source_ids": sorted(self.source_ids),
            "independent_lineage_count": 0,
            "observed_source_count": len(self.source_ids - {"predictive_generation"}),
            "corroboration_note": "multiple sources are attributions, not independent confirmation",
            "reported_by_provider": self.reported_by_provider,
            "fresh": self.fresh,
            "ambiguous": self.ambiguous,
            "threat_verdict": self.threat_verdict,
            "attributions": [a.as_dict() for a in self.attributions],
        }


def canonical_identity(hostname: str) -> tuple[str, str] | None:
    identity = parse_domain_identity(hostname)
    if not identity.registrable_domain or not identity.canonical_hostname:
        return None
    return identity.canonical_hostname, identity.icann_registrable_domain


class Registry:
    """Deduplicating registry keyed by (brand_id, canonical hostname)."""

    def __init__(self) -> None:
        self._items: dict[tuple[str, str], HCDBrandCandidate] = {}
        self.rejected: Counter[str] = Counter()

    def add(self, brand_id: str, hostname: str, attribution: Attribution) -> bool:
        if attribution.source_category not in SOURCE_CATEGORIES:
            raise ValueError(f"unknown source category: {attribution.source_category}")
        identity = canonical_identity(hostname)
        if identity is None:
            self.rejected["canonicalization_rejected"] += 1
            return False
        canonical, registrable = identity
        if canonical == registrable and attribution.source_category != PREDICTIVE_GENERATION:
            # A bare registrable domain is retained but flagged as ambiguous by
            # the matcher; it is never given an ownership or threat inference.
            pass
        key = (brand_id, canonical)
        candidate = self._items.get(key)
        if candidate is None:
            candidate = HCDBrandCandidate(brand_id, canonical, registrable)
            self._items[key] = candidate
        elif (candidate.canonical_hostname, candidate.registrable_domain) != (canonical, registrable):
            self.rejected["identity_conflict"] += 1
            return False
        if attribution not in candidate.attributions:
            candidate.attributions.append(attribution)
        return True

    def candidates(self, brand_id: str | None = None) -> list[HCDBrandCandidate]:
        return [
            item for (brand, _), item in self._items.items()
            if brand_id is None or brand == brand_id
        ]

    def identities(self, brand_id: str | None = None) -> set[str]:
        return {c.canonical_hostname for c in self.candidates(brand_id)}

    def as_dict(self) -> dict[str, Any]:
        items = self.candidates()
        return {
            "schema": POLICY_VERSION,
            "candidate_count": len(items),
            "attribution_count": sum(len(c.attributions) for c in items),
            "multi_source_candidates": sum(len(c.source_ids) > 1 for c in items),
            "rejected": dict(self.rejected),
            "corroboration_policy": "source count is attribution only; no independence claim",
            "threat_verdict": NO_THREAT_VERDICT,
            "candidates": [c.as_dict() for c in items],
        }


def source_neutral_score(candidate: HCDBrandCandidate) -> tuple[float, str]:
    """Rank by evidence, never by source type alone.

    Brand specificity and lexical resemblance come from the matcher score.
    Freshness, provider-reported threat association and independent lineage
    are separate additive factors. No source category dominates by default.
    """
    best = 0.0
    best_method = "none"
    for attribution in candidate.attributions:
        try:
            score = float(attribution.match_explanation.split("score=")[-1].split()[0])
        except (ValueError, IndexError):
            score = 0.0
        if score > best:
            best, best_method = score, attribution.match_method
    total = min(best, 1.0)
    if candidate.fresh:
        total += 0.05
    if candidate.reported_by_provider:
        total += 0.02  # investigation relevance, not maliciousness
    if len(candidate.independent_lineages) > 1:
        total += 0.02
    if candidate.ambiguous:
        total -= 0.10
    return round(total, 6), best_method


def rank(
    candidates: Iterable[HCDBrandCandidate], *, k: int = 250,
    family_reservation: float = 0.1,
) -> list[HCDBrandCandidate]:
    """Deterministic ranking with a minimum reservation per source family."""
    items = sorted(candidates, key=lambda c: (-source_neutral_score(c)[0],
                                              c.canonical_hostname, c.brand_id))
    if k <= 0 or not items:
        return []
    families: dict[str, list[HCDBrandCandidate]] = {}
    for item in items:
        for family in sorted(item.source_categories):
            families.setdefault(family, []).append(item)
    reserve = max(1, int(k * family_reservation)) if families else 0
    chosen: list[HCDBrandCandidate] = []
    seen: set[int] = set()
    for family in sorted(families):
        for item in families[family][:reserve]:
            marker = id(item)
            if marker not in seen:
                chosen.append(item)
                seen.add(marker)
    for item in items:
        if id(item) not in seen:
            chosen.append(item)
            seen.add(id(item))
    return chosen[:k]


def selected_at_k(candidates: Iterable[HCDBrandCandidate], k: int) -> list[HCDBrandCandidate]:
    return rank(candidates, k=k)
