"""DIE-05C metric helpers: explicit denominators and honest UNKNOWN values.

Measured metrics are computed only from permitted synthetic-controlled data or
committed historical regression fixtures. Label-dependent precision/recall are
represented with ``value=None`` and a non-zero ``undefined_reason``; they are
never written as zero. Unfilled ranking slots are not false positives.
"""
from __future__ import annotations

from typing import Any, Iterable, Mapping, Sequence

from . import die05c_config as cfg
from . import metrics as m

POLICY_VERSION = "die05c-metrics-v1"
UNKNOWN_REASON = "independent_labels_blocked"


def measured_ratio(
    name: str,
    numerator: int | float,
    denominator: int,
    *,
    unit: str,
    denominator_policy: str,
    extra: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """A label-free ratio with an explicit numerator and denominator."""
    return m.ratio_metric(
        name, numerator, denominator, unit=unit,
        denominator_policy=denominator_policy, extra=extra,
    ).as_dict()


def measured_count(name: str, count: int, *, unit: str,
                   extra: Mapping[str, Any] | None = None) -> dict[str, Any]:
    result = m.count_metric(name, count, unit=unit)
    if extra:
        result.extra.update(dict(extra))
    return result.as_dict()


def unknown_metric(
    name: str,
    *,
    extra: Mapping[str, Any] | None = None,
    reason: str = UNKNOWN_REASON,
) -> dict[str, Any]:
    """A label-dependent metric that cannot be computed: UNKNOWN, never 0."""
    return {
        "name": name,
        "value": None,
        "numerator": None,
        "denominator": None,
        "unit": "labelled-entity",
        "denominator_policy": (
            "independent, held-out labels are required; denominator is not available"
        ),
        "undefined_reason": reason,
        "extra": dict(extra or {}),
        "metric_version": m.POLICY_VERSION,
        "status": "UNKNOWN",
    }


def label_dependent_block(*, brand_id: str | None = None, k: int | None = None) -> dict[str, Any]:
    extra: dict[str, Any] = {}
    if brand_id is not None:
        extra["brand_id"] = brand_id
    if k is not None:
        extra["k"] = k
    return {
        name: unknown_metric(name, extra=extra)
        for name in cfg.LABEL_DEPENDENT_METRICS
    }


def identity_layers(
    raw_records: int,
    observed_records: int,
    normalized: Sequence[Any],
) -> dict[str, Any]:
    """Counts for each identity layer, kept separate by construction.

    ``normalized`` holds core.identity projections of the arm's candidate
    entities. A hostname may span several registrable domains; layers are
    reported as distinct counts with their own denominators, never merged.
    """
    hostnames = {item.canonical_hostname for item in normalized if item.canonical_hostname}
    icann = {item.registrable_domain for item in normalized if item.registrable_domain}
    hosted = {
        item.private_registrable_domain
        for item in normalized
        if item.private_registrable_domain
        and item.private_registrable_domain != item.registrable_domain
    }
    urls = {
        item.url_scope.display_url
        for item in normalized
        if item.url_scope is not None and item.url_scope.display_url
    }
    layers = {
        "raw_records": raw_records,
        "observations": observed_records,
        "canonical_hostnames": len(hostnames),
        "icann_registrable_domains": len(icann),
        "hosted_tenants": len(hosted),
        "urls": len(urls),
    }
    return {
        name: {
            "count": layers[name],
            "share_of_raw_records": measured_ratio(
                f"{name}_share", layers[name], raw_records,
                unit="identity-unit",
                denominator_policy="all raw records of this arm",
                extra={"identity_layer": name},
            ),
        }
        for name in cfg.IDENTITY_LAYERS
    }


def funnel_stage(
    name: str,
    numerator: int | float,
    denominator: int,
    *,
    unit: str,
    denominator_policy: str,
    extra: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """One explicit funnel stage; a zero denominator stays undefined."""
    metric = measured_ratio(
        name, numerator, denominator, unit=unit,
        denominator_policy=denominator_policy, extra=extra,
    )
    return {
        "stage": name,
        "numerator": metric["numerator"],
        "denominator": metric["denominator"],
        "value": metric["value"],
        "undefined_reason": metric["undefined_reason"],
        "unit": unit,
        "denominator_policy": denominator_policy,
        "extra": metric["extra"],
    }


def k_metrics(
    *,
    top_k: Sequence[str],
    source_entities: frozenset[str],
    comparison_top_k: frozenset[str] | None,
    matched_candidates: int,
    considered_candidates: int,
    abstained_candidates: int,
    k: int,
    duplicate_records: int,
    raw_records: int,
) -> dict[str, Any]:
    """Label-free metrics at one ranking depth."""
    retained = set(top_k)
    compared = frozenset(comparison_top_k or ())
    overlap = retained & compared
    union = retained | compared
    incremental = retained - compared if compared else frozenset()
    return {
        "k": k,
        "production_relevant": k == cfg.PRODUCTION_RELEVANT_K,
        "source_coverage": measured_ratio(
            "source_coverage", len(retained & source_entities), len(source_entities),
            unit="source-entity",
            denominator_policy=cfg.DENOMINATOR_POLICIES["source_coverage"],
            extra={"k": k},
        ),
        "overlap_jaccard": measured_ratio(
            "overlap_jaccard", len(overlap), len(union),
            unit="candidate-entity",
            denominator_policy=cfg.DENOMINATOR_POLICIES["overlap_jaccard"],
            extra={"k": k, "comparison_provided": bool(comparison_top_k)},
        ),
        "volume": measured_count(
            "volume", len(retained), unit="candidate-entity", extra={"k": k},
        ),
        "retention_rate": measured_ratio(
            "retention_rate", len(retained), matched_candidates,
            unit="candidate-entity",
            denominator_policy=cfg.DENOMINATOR_POLICIES["retention_rate"],
            extra={"k": k},
        ),
        "displacement": measured_ratio(
            "displacement", len(compared - retained), len(compared),
            unit="candidate-entity",
            denominator_policy=cfg.DENOMINATOR_POLICIES["displacement"],
            extra={"k": k, "comparison_provided": bool(comparison_top_k)},
        ),
        "incremental_volume": measured_ratio(
            "incremental_volume", len(incremental), len(compared),
            unit="candidate-entity",
            denominator_policy=cfg.DENOMINATOR_POLICIES["incremental_volume"],
            extra={"k": k, "comparison_provided": bool(comparison_top_k)},
        ),
        "abstention": measured_ratio(
            "abstention", abstained_candidates, considered_candidates,
            unit="candidate-entity",
            denominator_policy=cfg.DENOMINATOR_POLICIES["abstention"],
            extra={"k": k, "stage": "matcher"},
        ),
        "unfilled_slots": measured_count(
            "unfilled_slots", max(0, k - len(retained)), unit="requested-slot",
            extra={"k": k, "counted_as_false_positive": False},
        ),
        "duplicate_inflation": measured_ratio(
            "duplicate_inflation", duplicate_records, raw_records,
            unit="source-record",
            denominator_policy=cfg.DENOMINATOR_POLICIES["duplicate_inflation"],
            extra={"k": k},
        ),
        "label_dependent_metrics": label_dependent_block(k=k),
    }


def k_funnel(
    *,
    raw_records: int,
    parsed_records: int,
    observation_records: int,
    eligible_observations: int,
    canonical_hostnames: int,
    matched_candidates: int,
    deduplicated_candidates: int,
    top_k: Sequence[str],
    k: int,
    verification_slots: int,
) -> list[dict[str, Any]]:
    """Funnel with a numerator and denominator for every stage at this K."""
    return [
        funnel_stage("raw_records", raw_records, raw_records,
                     unit="source-record", denominator_policy="identity stage: all raw records"),
        funnel_stage("parsed", parsed_records, raw_records,
                     unit="source-record", denominator_policy="all raw records of this arm"),
        funnel_stage("observation_eligible", eligible_observations, observation_records,
                     unit="observation-record",
                     denominator_policy="observation records offered to this arm",
                     extra={"zero_when_no_observation_source": observation_records == 0}),
        funnel_stage("canonical_hostnames", canonical_hostnames, parsed_records,
                     unit="canonical-hostname", denominator_policy="parsed records of this arm"),
        funnel_stage("matched_M4", matched_candidates, deduplicated_candidates,
                     unit="candidate-entity", denominator_policy="deduplicated candidates"),
        funnel_stage("after_dedup", deduplicated_candidates, deduplicated_candidates,
                     unit="candidate-entity", denominator_policy="identity stage: deduplicated candidates"),
        funnel_stage("retained_at_K", len(top_k), k,
                     unit="requested-slot",
                     denominator_policy="requested offline ranking depth; unfilled slots are not false positives",
                     extra={"k": k, "unfilled_slots": max(0, k - len(top_k))}),
        funnel_stage("selected_for_verification", min(verification_slots, len(top_k)),
                     verification_slots, unit="verification-slot",
                     denominator_policy="fixed production verification cap 8; never raised by K"),
    ]


__all__ = [
    "POLICY_VERSION", "UNKNOWN_REASON", "measured_ratio", "measured_count",
    "unknown_metric", "label_dependent_block", "identity_layers",
    "funnel_stage", "k_metrics", "k_funnel",
]
