"""Experimental brand relevance strategies for DIE-05A.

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

This module is experiment-only: no production module imports it, there is no
network access and no live data is consulted.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Iterable, Mapping

from core.identity import parse_domain_identity
from core.similarity import similarity_ratio

from .contracts import BrandProfile, DiscoveryCandidate, DiscoveryObservation
from .normalization import (
    NormalizedObservation,
    normalize_candidate,
    normalize_entity,
    normalize_observation,
)

__all__ = [
    "M1", "M2", "M3", "M4", "STRATEGIES", "match", "explain",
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

# The only source_metadata key that is allowed to influence a score. Threat
# labels, AI verdicts and ownership claims are intentionally not in this set.
_SAFE_METADATA_KEYS: frozenset[str] = frozenset({"authorized_context"})


@dataclass(frozen=True, slots=True)
class _Subject:
    normalized: NormalizedObservation
    authorized_context: bool
    core_token: str


@dataclass(frozen=True, slots=True)
class _BrandTerms:
    brand_id: str
    domain_full: str
    domain_core: str
    domain_skeleton: str
    exact_terms: tuple[str, ...]
    lexical_terms: tuple[str, ...]
    alias_skeletons: tuple[str, ...]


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


def _dedup(items: Iterable[str]) -> tuple[str, ...]:
    return tuple(dict.fromkeys(item for item in items if item))


def _name_terms(text: str) -> tuple[str, ...]:
    """Lexical terms from a brand *name*; not an entity normalization step."""
    folded = text.casefold().strip()
    if not folded:
        return ()
    tokens = tuple(
        token for token in re.split(r"[^\w]+", folded, flags=re.UNICODE) if token
    )
    return _dedup((folded,) + tokens)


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


def _brand_terms(brand: BrandProfile) -> _BrandTerms:
    domain = parse_domain_identity(brand.primary_domain)
    domain_full = domain.icann_registrable_domain or domain.canonical_hostname
    domain_core = domain_full.split(".", 1)[0] if domain_full else ""

    name_terms: list[str] = []
    alias_skeletons: list[str] = []
    alias_cores: list[str] = []
    for name in (brand.primary_name,) + tuple(brand.aliases):
        name_terms.extend(_name_terms(name))
        alias_domain = parse_domain_identity(name)
        if alias_domain.icann_registrable_domain:
            alias_core = alias_domain.icann_registrable_domain.split(".", 1)[0]
            alias_cores.append(alias_core)
            alias_skeletons.append(alias_domain.confusable_skeleton)

    return _BrandTerms(
        brand_id=brand.brand_id,
        domain_full=domain_full,
        domain_core=domain_core,
        domain_skeleton=domain.confusable_skeleton,
        exact_terms=_dedup((domain_core,) + tuple(name_terms) + tuple(alias_cores)),
        lexical_terms=_dedup((domain_core,) + tuple(name_terms)),
        alias_skeletons=_dedup(tuple(alias_skeletons)),
    )


def _is_generic_or_short(token: str) -> bool:
    return token in GENERIC_TOKENS or len(token) <= SHORT_TOKEN_MAX


def _matches_asset(value: str, subject: _Subject) -> bool:
    normalized = normalize_entity(value)
    if not normalized.canonical_hostname:
        return normalized.original.casefold() == subject.normalized.original.casefold()
    if normalized.canonical_hostname == subject.normalized.canonical_hostname:
        return True
    if normalized.registrable_domain and normalized.registrable_domain == subject.normalized.registrable_domain:
        return True
    if normalized.wildcard_input and subject.normalized.canonical_hostname.endswith(
        "." + normalized.canonical_hostname
    ):
        return True
    return False


def _components(subject: _Subject, brand: BrandProfile, terms: _BrandTerms) -> _Components:
    normalized = subject.normalized
    core = subject.core_token
    registrable_labels = tuple(
        normalized.registrable_domain.split(".")
    ) if normalized.registrable_domain else ()

    # M1: exact primary domain, then an exact whole-token match in the
    # registrable label, then an explicitly ambiguous hosted-subdomain match.
    if normalized.registrable_domain and normalized.registrable_domain == terms.domain_full:
        m1 = (1.0, "exact_primary_domain")
    elif core and core in terms.exact_terms:
        m1 = (1.0, "boundary_token_registrable")
    elif any(
        label and label not in registrable_labels and label in terms.exact_terms
        for label in normalized.labels
    ):
        m1 = (0.0, "hosted_subdomain_ambiguous")
    else:
        m1 = (0.0, "no_exact_token")

    # M2: normalized lexical similarity via the shared DIE-03 helper.
    if not core or _is_generic_or_short(core):
        m2 = (0.0, "generic_or_short_term")
    elif not terms.lexical_terms:
        m2 = (0.0, "no_brand_terms")
    else:
        best = max(similarity_ratio(core, term) for term in terms.lexical_terms)
        m2 = (best if best >= M2_THRESHOLD else 0.0, "normalized_lexical")

    # M3: confusable skeletons are observational only and never assert
    # ownership. Exact domains are handled by M1 instead.
    if normalized.registrable_domain and normalized.registrable_domain == terms.domain_full:
        m3 = (0.0, "exact_domain_not_confusable")
    elif not normalized.confusable_skeleton:
        m3 = (0.0, "no_skeleton")
    elif normalized.confusable_skeleton in (terms.domain_skeleton,) + terms.alias_skeletons:
        m3 = (M3_CONFUSABLE_SCORE, "confusable_skeleton_equal")
    else:
        m3 = (0.0, "no_confusable_match")

    excluded = any(_matches_asset(value, subject) for value in brand.known_exclusions)
    authorized = subject.authorized_context or any(
        _matches_asset(value, subject) for value in brand.approved_assets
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
    subject: Any, brands: Iterable[BrandProfile], strategy: str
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

    selections: dict[str, _Selection] = {}
    for profile in profiles:
        terms = _brand_terms(profile)
        comps = _components(normalized_subject, profile, terms)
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
    """Return brand_id -> relevance score; an empty mapping means abstention."""
    scores, _ = _evaluate(observation_or_candidate, brands, strategy)
    return scores


def explain(
    observation_or_candidate: Any,
    brands: Iterable[BrandProfile],
    strategy: str,
) -> dict[str, Any]:
    """Return the fully transparent score breakdown for :func:`match`."""
    _, details = _evaluate(observation_or_candidate, brands, strategy)
    return details
