"""DIE-05C deterministic, source-neutral offline schedulers.

All source-contribution arms (D0/D1/D2) share one scheduler. All scheduling
arms (D2 baseline, D3 source-diverse, D4 evidence-aware, D5 hybrid) operate on
the identical frozen union. Every strategy is defined for generated and
observed candidates alike: when a strategy cannot naturally rank a source type,
the disclosed source-neutral key is used for that type instead of granting one
arm a stronger scheduler.

Selection receives only a label-free projection. Corpus relevance labels,
held-out entity sets and verdicts can never enter ranking.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterable, Mapping, Sequence

from . import die05c_config as cfg

POLICY_VERSION = "die05c-scheduler-v1"

SOURCE_NEUTRAL = "source_neutral"
D2_BASELINE = "D2_BASELINE"
D3_SOURCE_DIVERSE = "D3_SOURCE_DIVERSE"
D4_EVIDENCE_AWARE = "D4_EVIDENCE_AWARE"
D5_HYBRID = "D5_HYBRID"
STRATEGIES = (SOURCE_NEUTRAL, D2_BASELINE, D3_SOURCE_DIVERSE, D4_EVIDENCE_AWARE, D5_HYBRID)

_FORBIDDEN_SELECTION_TOKENS = (
    "label", "reference", "truth", "ground", "held_out", "heldout",
    "annotat", "verdict", "malicious", "abuse_label",
)

STRATEGY_DEFINITIONS = {
    SOURCE_NEUTRAL: (
        "source-neutral; rank by (-M4 relevance, canonical_entity) for every source type"
    ),
    D2_BASELINE: "same source-neutral key as the source-contribution arms",
    D3_SOURCE_DIVERSE: (
        "deterministic round-robin over source_id buckets (generated included), "
        "bucket order by (-bucket_size, source_id), members by source-neutral key"
    ),
    D4_EVIDENCE_AWARE: (
        "rank by (-independent lineage count, -M4 relevance, canonical_entity); "
        "generated candidates have zero lineages and use the same key"
    ),
    D5_HYBRID: (
        "reserve four slots for evidence-backed candidates by evidence-aware key, "
        "then fill by source-neutral key; duplicates removed deterministically"
    ),
}


class LabelLeakageError(ValueError):
    """Raised when a non-selection field reaches the scheduler."""


def assert_no_label_fields(fields: Mapping[str, Any]) -> None:
    """Fail closed if a label, reference or verdict field reaches selection."""
    for key in fields:
        lowered = str(key).lower()
        if any(token in lowered for token in _FORBIDDEN_SELECTION_TOKENS):
            raise LabelLeakageError(f"non-selection field in ranking input: {key}")


@dataclass(frozen=True, slots=True)
class SelectionView:
    """The only data a scheduler is allowed to see."""

    entity: str
    source_id: str
    origin: str
    relevance_score: float
    evidence_count: int

    def as_dict(self) -> dict[str, Any]:
        return {
            "entity": self.entity,
            "source_id": self.source_id,
            "origin": self.origin,
            "relevance_score": self.relevance_score,
            "evidence_count": self.evidence_count,
        }

    def assert_clean(self) -> None:
        assert_no_label_fields(self.as_dict())


def build_view(
    entity: str,
    source_id: str,
    origin: str,
    relevance_score: float,
    evidence_count: int,
) -> SelectionView:
    view = SelectionView(
        entity=entity,
        source_id=source_id,
        origin=origin,
        relevance_score=float(relevance_score),
        evidence_count=int(evidence_count),
    )
    view.assert_clean()
    return view


def source_neutral_key(view: SelectionView) -> tuple[float, str]:
    """Identical ranking key for every source type (disclosed fallback)."""
    return (-view.relevance_score, view.entity)


def evidence_key(view: SelectionView) -> tuple[int, float, str]:
    return (-view.evidence_count, -view.relevance_score, view.entity)


def rank_views(views: Sequence[SelectionView], strategy: str) -> list[str]:
    """Return a deterministic entity ordering for one offline scheduler."""
    if strategy not in STRATEGIES:
        raise ValueError(f"unknown DIE-05C scheduler strategy: {strategy!r}")
    for view in views:
        view.assert_clean()
    ordered: list[SelectionView]
    if strategy in (SOURCE_NEUTRAL, D2_BASELINE):
        ordered = sorted(views, key=source_neutral_key)
    elif strategy == D3_SOURCE_DIVERSE:
        buckets: dict[str, list[SelectionView]] = {}
        for view in sorted(views, key=source_neutral_key):
            buckets.setdefault(view.source_id, []).append(view)
        bucket_order = sorted(buckets, key=lambda key: (-len(buckets[key]), key))
        ordered = []
        while any(buckets.values()):
            for source_id in bucket_order:
                bucket = buckets[source_id]
                if bucket:
                    ordered.append(bucket.pop(0))
    elif strategy == D4_EVIDENCE_AWARE:
        ordered = sorted(views, key=evidence_key)
    else:  # D5_HYBRID
        evidence_backed = [view for view in views if view.evidence_count > 0]
        reserved = sorted(evidence_backed, key=evidence_key)[:4]
        reserved_ids = {view.entity for view in reserved}
        rest = [view for view in views if view.entity not in reserved_ids]
        ordered = reserved + sorted(rest, key=source_neutral_key)
    seen: set[str] = set()
    return [view.entity for view in ordered if not (view.entity in seen or seen.add(view.entity))]


def scheduler_config() -> dict[str, Any]:
    return {
        "policy_version": POLICY_VERSION,
        "strategies": list(STRATEGIES),
        "definitions": dict(sorted(STRATEGY_DEFINITIONS.items())),
        "source_neutral_representation": cfg.SOURCE_NEUTRAL_REPRESENTATION,
        "held_out_labels_used": False,
        "source_contribution_strategy": SOURCE_NEUTRAL,
        "scheduling_arms": {
            "D2_BASELINE": SOURCE_NEUTRAL,
            "D3_SOURCE_DIVERSE": D3_SOURCE_DIVERSE,
            "D4_EVIDENCE_AWARE": D4_EVIDENCE_AWARE,
            "D5_HYBRID": D5_HYBRID,
        },
    }


__all__ = [
    "POLICY_VERSION", "SOURCE_NEUTRAL", "D2_BASELINE", "D3_SOURCE_DIVERSE",
    "D4_EVIDENCE_AWARE", "D5_HYBRID", "STRATEGIES", "STRATEGY_DEFINITIONS",
    "LabelLeakageError", "assert_no_label_fields", "SelectionView", "build_view",
    "source_neutral_key", "evidence_key", "rank_views", "scheduler_config",
]
