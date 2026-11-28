"""Experimental brand relevance strategies for DIE-05A (DIE-05B optimization).

Four *transparent*, deterministic strategies are provided:

* M1 - exact/boundary token matching on core-identity labels.
* M2 - normalized lexical similarity (reuses ``core.similarity.similarity_ratio``).
* M3 - Unicode confusable skeleton equality (reuses the DIE-03 skeleton in
  ``core.identity``; the older heuristic ``core.confusables`` is deliberately
  not used).
* M4 - transparent combination with aliases, known exclusions, generic-name
  ambiguity, authorized context and explicit uncertainty.

Hard rules for every strategy:

* Relevance is *not* ownership, maliciousness or an AI verdict.
* Threat labels and other source metadata are never read, except the single
  allow-listed ``authorized_context`` boolean.
* Confusable equality can never assert ownership; it is capped and uncertain.
* Ambiguous inputs abstain by returning an empty score mapping.

DIE-05B adds an *additive*, offline optimization.  Brand-derived identity work
is frozen once (``prefilter.freeze_brands``) instead of being repeated for every
brand on every record, and a sound indexed prefilter narrows the brands that a
record can affect.  The exhaustive path is preserved as ``match_reference`` /
``explain``; ``match`` uses the prefilter.  Both share the very same component
and selection code, so equivalence is limited only by prefilter soundness.

This module is experiment-only: no production module imports it, there is no
network access and no live data is consulted.
"""
from __future__ import annotations

import hashlib
import json
from collections import Counter
from dataclasses import dataclass
from typing import Any, Iterable

from core.similarity import similarity_ratio

from .contracts import BrandProfile, DiscoveryCandidate, DiscoveryObservation
from .normalization import (
    NormalizedObservation,
    normalize_candidate,
    normalize_entity,
    normalize_observation,
)
from .prefilter import (
    FROZEN_SCHEMA_VERSION,
    PREFILTER_SCHEMA_VERSION,
    FrozenBrand,
    bounds_allow,
    candidate_result,
    freeze_brands,
    name_terms as _name_terms,
)

__all__ = [
    "M1", "M2", "M3", "M4", "STRATEGIES", "MATCHING_VERSION",
    "MATCHING_ALGORITHM_FINGERPRINT", "match", "match_reference", "explain",
    "explain_optimized",
]

M1 = "M1"
M2 = "M2"
M3 = "M3"
M4 = "M4"
STRATEGIES: frozenset[str] = frozenset({M1, M2, M3, M4})

# Experiment-local constants. No production scoring weight is defined here.
M2_THRESHOLD = 0.80
AMBIGUITY_EPSILON = 0.05
M3_CONFUSABLE_SCORE = 0.60
M4_BOUNDARY_SCORE = 0.90
M4_LEXICAL_CAP = 0.85
SHORT_TOKEN_MAX = 3
GENERIC_TOKENS: frozenset[str] = frozenset({
    "ace", "air", "app", "bank", "best", "biz", "card", "city", "club",
    "cloud", "co", "com", "corp", "credit", "data", "day", "email", "fast",
    "go", "group", "home", "info", "lab", "labs", "link", "mail", "media",
    "mobile", "net", "news", "one", "online", "org", "pay", "plus", "pro",
    "secure", "service", "services", "shop", "smart", "star", "store",
    "tech", "trade", "travel", "web", "world", "www",
})

MATCHING_VERSION = "die05b-matching-v1"


def _algorithm_fingerprint() -> str:
    payload = {
        "version": MATCHING_VERSION,
        "frozen_schema": FROZEN_SCHEMA_VERSION,
        "prefilter_schema": PREFILTER_SCHEMA_VERSION,
        "strategies": sorted(STRATEGIES),
        "m2_threshold": M2_THRESHOLD,
        "ambiguity_epsilon": AMBIGUITY_EPSILON,
        "m3_confusable_score": M3_CONFUSABLE_SCORE,
        "m4_boundary_score": M4_BOUNDARY_SCORE,
        "m4_lexical_cap": M4_LEXICAL_CAP,
        "short_token_max": SHORT_TOKEN_MAX,
        "generic_tokens": sorted(GENERIC_TOKENS),
    }
    return hashlib.sha256(
        json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
        .encode("utf-8")
    ).hexdigest()


MATCHING_ALGORITHM_FINGERPRINT = _algorithm_fingerprint()

# The only source_metadata key that is allowed to influence a score. Threat
# labels, AI verdicts and ownership claims are intentionally not in this set.
_SAFE_METADATA_KEYS: frozenset[str] = frozenset({"authorized_context"})


@dataclass(frozen=True, slots=True)
class _Subject:
    normalized: NormalizedObservation
    authorized_context: bool
    core_token: str


@dataclass(frozen=True, slots=True)
class _Components:
    m1: tuple[float, str]
    m2: tuple[float, str]
    m3: tuple[float, str]
    excluded: bool
    authorized: bool


@dataclass(frozen=True, slots=True)
class _Selection:
    score: float
    reason: str
    uncertain: bool
    authorized_context: bool


def _subject(subject: Any) -> _Subject:
    if isinstance(subject, NormalizedObservation):
        normalized = subject
        authorized = False
    elif isinstance(subject, DiscoveryObservation):
        normalized = normalize_observation(subject)
        metadata = subject.source_metadata
        authorized = any(
            metadata.get(key) is True for key in _SAFE_METADATA_KEYS
        )
    elif isinstance(subject, DiscoveryCandidate):
        normalized = normalize_candidate(subject)
        authorized = False
    elif isinstance(subject, str):
        normalized = normalize_entity(subject)
        authorized = False
    else:
        raise TypeError(f"unsupported subject type: {type(subject).__name__}")

    source = normalized.registrable_domain or normalized.canonical_hostname
    core_token = source.split(".", 1)[0] if source else ""
    return _Subject(normalized, authorized, core_token)


def _is_generic_or_short(token: str) -> bool:
    return token in GENERIC_TOKENS or len(token) <= SHORT_TOKEN_MAX


def _components(
    subject: _Subject,
    brand: FrozenBrand,
    similarity_cache: dict[tuple[str, str], float],
    core_bag: Counter[str],
    reachable_terms: frozenset[str] | None,
) -> _Components:
    """Compute M1/M2/M3 and safety gates from a frozen brand.

    All logic mirrors the pre-DIE-05B reference exactly.  M2 adds two *sound*
    early bounds (length and character multiset) and a per-record similarity
    cache; neither can discard a term that could reach ``M2_THRESHOLD``.
    """
    normalized = subject.normalized
    core = subject.core_token
    registrable = normalized.registrable_domain
    registrable_labels = tuple(registrable.split(".")) if registrable else ()

    # M1: exact primary domain, then an exact whole-token match in the
    # registrable label, then an explicitly ambiguous hosted-subdomain match.
    if registrable and registrable == brand.domain_full:
        m1 = (1.0, "exact_primary_domain")
    elif core and core in brand.exact_terms:
        m1 = (1.0, "boundary_token_registrable")
    elif any(
        label and label not in registrable_labels and label in brand.exact_terms
        for label in normalized.labels
    ):
        m1 = (0.0, "hosted_subdomain_ambiguous")
    else:
        m1 = (0.0, "no_exact_token")

    # M2: normalized lexical similarity via the shared DIE-03 helper.
    if not core or _is_generic_or_short(core):
        m2 = (0.0, "generic_or_short_term")
    elif not brand.lexical_terms:
        m2 = (0.0, "no_brand_terms")
    else:
        best = 0.0
        for term in brand.lexical_terms:
            if reachable_terms is not None:
                if term not in reachable_terms:
                    continue
            elif not bounds_allow(
                core, term, threshold=M2_THRESHOLD,
                core_bag=core_bag, term_bag=brand.term_bags[term],
            ):
                continue
            key = (core, term)
            cached = similarity_cache.get(key)
            if cached is None:
                cached = similarity_ratio(core, term)
                similarity_cache[key] = cached
            if cached > best:
                best = cached
            if best >= 1.0:
                break
        m2 = (best if best >= M2_THRESHOLD else 0.0, "normalized_lexical")

    # M3: confusable skeletons are observational only and never assert
    # ownership. Exact domains are handled by M1 instead.
    if registrable and registrable == brand.domain_full:
        m3 = (0.0, "exact_domain_not_confusable")
    elif not normalized.confusable_skeleton:
        m3 = (0.0, "no_skeleton")
    elif (
        normalized.confusable_skeleton == brand.domain_skeleton
        or normalized.confusable_skeleton in brand.alias_skeletons
    ):
        m3 = (M3_CONFUSABLE_SCORE, "confusable_skeleton_equal")
    else:
        m3 = (0.0, "no_confusable_match")

    excluded = any(asset.matches(normalized) for asset in brand.exclusions)
    authorized = subject.authorized_context or any(
        asset.matches(normalized) for asset in brand.approved
    )
    return _Components(m1, m2, m3, excluded, authorized)


def _select(strategy: str, comps: _Components) -> _Selection:
    if comps.excluded:
        return _Selection(0.0, "known_exclusion", False, False)
    if comps.authorized:
        return _Selection(1.0, "authorized_context", False, True)

    if strategy == M1:
        score, reason = comps.m1
    elif strategy == M2:
        score, reason = comps.m2
    elif strategy == M3:
        score, reason = comps.m3
    else:
        if comps.m1[1] == "exact_primary_domain":
            score, reason = comps.m1
        elif comps.m1[1] == "boundary_token_registrable":
            score, reason = M4_BOUNDARY_SCORE, comps.m1[1]
        elif comps.m2[0] > 0.0:
            score, reason = min(comps.m2[0], M4_LEXICAL_CAP), comps.m2[1]
        elif comps.m3[0] > 0.0:
            score, reason = comps.m3
        elif comps.m1[1] == "hosted_subdomain_ambiguous":
            score, reason = 0.0, comps.m1[1]
        else:
            score, reason = 0.0, "no_match"

    if reason in {"hosted_subdomain_ambiguous", "generic_or_short_term"}:
        score = 0.0
    uncertain = reason in {
        "boundary_token_registrable", "normalized_lexical", "confusable_skeleton_equal"
    }
    return _Selection(score, reason, uncertain, False)


def _evaluate(
    subject: Any,
    brands: Iterable[BrandProfile],
    strategy: str,
    *,
    prefilter: bool = True,
) -> tuple[dict[str, float], dict[str, Any]]:
    if strategy not in STRATEGIES:
        raise ValueError(f"unknown brand matching strategy: {strategy!r}")

    normalized_subject = _subject(subject)
    normalized = normalized_subject.normalized
    details: dict[str, Any] = {
        "strategy": strategy,
        "entity": {
            "original": normalized.original,
            "canonical_hostname": normalized.canonical_hostname,
            "registrable_domain": normalized.registrable_domain,
            "confusable_skeleton": normalized.confusable_skeleton,
            "input_form": normalized.input_form,
        },
        "scores": {},
        "brands": {},
        "abstained": True,
        "abstention_reasons": [],
        "ownership_claim": False,
    }

    def abstain(reason: str) -> tuple[dict[str, float], dict[str, Any]]:
        details["abstention_reasons"].append(reason)
        return {}, details

    if not normalized.canonical_hostname or normalized.validation == "rejected":
        return abstain("invalid_entity")

    profiles = tuple(brands)
    if not profiles:
        return abstain("no_brands")
    if len({profile.brand_id for profile in profiles}) != len(profiles):
        return abstain("duplicate_brand_id")

    index = freeze_brands(
        profiles,
        policy_version=MATCHING_VERSION,
        algorithm_fingerprint=MATCHING_ALGORITHM_FINGERPRINT,
    )
    if prefilter:
        selection = candidate_result(
            index,
            normalized,
            strategies=STRATEGIES if strategy == M4 else frozenset({strategy}),
            threshold=M2_THRESHOLD,
            is_generic_or_short=_is_generic_or_short,
            authorized_context=normalized_subject.authorized_context,
            core_token=normalized_subject.core_token,
            labels=normalized.labels,
        )
        chosen = selection.indices
    else:
        selection = None
        chosen = tuple(range(len(profiles)))

    details["prefilter"] = {
        "enabled": prefilter,
        "schema_version": PREFILTER_SCHEMA_VERSION,
        "frozen_schema_version": FROZEN_SCHEMA_VERSION,
        "algorithm_fingerprint": MATCHING_ALGORITHM_FINGERPRINT,
        "frozen_index_fingerprint": index.cache_key,
        "brands_total": len(profiles),
        "brands_evaluated": len(chosen),
        "evaluated_brand_ids": [profiles[i].brand_id for i in chosen],
        "exact": True,
    }

    similarity_cache: dict[tuple[str, str], float] = {}
    core_bag = Counter(normalized_subject.core_token)
    selections: dict[str, _Selection] = {}
    for position in chosen:
        profile = profiles[position]
        reachable = (
            None if selection is None or selection.reachable_terms is None
            or strategy in (M1, M3)
            else selection.reachable_terms.get(position, frozenset())
        )
        comps = _components(
            normalized_subject, index.brands[position], similarity_cache,
            core_bag, reachable,
        )
        selected = _select(strategy, comps)
        selections[profile.brand_id] = selected
        details["brands"][profile.brand_id] = {
            "components": {
                M1: {"score": comps.m1[0], "reason": comps.m1[1]},
                M2: {"score": comps.m2[0], "reason": comps.m2[1]},
                M3: {"score": comps.m3[0], "reason": comps.m3[1]},
            },
            "score": selected.score,
            "reason": selected.reason,
            "uncertain": selected.uncertain,
            "authorized_context": selected.authorized_context,
            "excluded": comps.excluded,
            "ownership_asserted": False,
        }

    positive = {
        brand_id: item for brand_id, item in selections.items() if item.score > 0.0
    }
    if not positive:
        explained = [
            item.reason for item in selections.values()
            if item.reason in {"hosted_subdomain_ambiguous", "known_exclusion"}
        ]
        return abstain(explained[0] if explained else "no_match")

    exact_primary = {
        brand_id for brand_id, item in positive.items()
        if item.reason == "exact_primary_domain"
    }
    if (
        _is_generic_or_short(normalized_subject.core_token)
        and not exact_primary
    ):
        return abstain("generic_or_short_term")

    if len(positive) > 1:
        ordered = sorted(
            positive.items(), key=lambda pair: (-pair[1].score, pair[0])
        )
        if ordered[0][1].score - ordered[1][1].score <= AMBIGUITY_EPSILON:
            return abstain("multiple_possible_brands")

    scores = {brand_id: item.score for brand_id, item in positive.items()}
    details["scores"] = scores
    details["abstained"] = False
    return scores, details


def match(
    observation_or_candidate: Any,
    brands: Iterable[BrandProfile],
    strategy: str,
) -> dict[str, float]:
    """Return brand_id -> relevance score; an empty mapping means abstention.

    Uses the sound indexed prefilter.  ``match_reference`` is the exhaustive
    cross-check and must always agree.
    """
    scores, _ = _evaluate(observation_or_candidate, brands, strategy, prefilter=True)
    return scores


def match_reference(
    observation_or_candidate: Any,
    brands: Iterable[BrandProfile],
    strategy: str,
) -> dict[str, float]:
    """Exhaustive reference: every brand is evaluated, no prefilter."""
    scores, _ = _evaluate(observation_or_candidate, brands, strategy, prefilter=False)
    return scores


def explain(
    observation_or_candidate: Any,
    brands: Iterable[BrandProfile],
    strategy: str,
) -> dict[str, Any]:
    """Return the fully transparent score breakdown for :func:`match`.

    Deliberately exhaustive: diagnostics show every brand, not just the
    prefilter survivors.  Scores are identical to :func:`match`.
    """
    _, details = _evaluate(observation_or_candidate, brands, strategy, prefilter=False)
    return details


def explain_optimized(
    observation_or_candidate: Any,
    brands: Iterable[BrandProfile],
    strategy: str,
) -> dict[str, Any]:
    """Return the prefiltered breakdown, including candidate/set size evidence."""
    _, details = _evaluate(observation_or_candidate, brands, strategy, prefilter=True)
    return details
