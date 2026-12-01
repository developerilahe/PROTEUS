"""DIE-05B frozen brand representations and a sound indexed prefilter.

Experiment-only, additive, offline.  This module never imports production code
other than the existing DIE-03 identity helpers and never broadens what
``brand_matching`` is allowed to assert (relevance is not ownership).

Two distinct optimizations live here:

1. ``freeze_brands`` computes every brand-derived value once and caches it under
   a versioned SHA-256 fingerprint.  The reference matcher used to recompute
   IDNA/UTS46 parsing, confusable skeletons and asset normalization for *every*
   record of *every* brand (O(records x brands) identity work).  Frozen values
   are byte-for-byte the same values, so freezing cannot change a score.

2. ``candidate_indices`` is a conservative prefilter.  It never claims a brand
   cannot match unless a *proven* bound rules it out:

   * exact token / registrable-domain / label indexes cover M1;
   * a confusable-skeleton index covers M3;
   * pre-normalized asset indexes cover exclusions and approved assets (which
     can decide a score independently of any lexical similarity);
   * a length bound ``min(len_a, len_b) >= T * max(len_a, len_b)`` covers M2,
     because Damerau-Levenshtein distance is at least the length difference;
   * a character-multiset bound ``dist >= max_c |count_a(c)-count_b(c)|`` and
     ``dist >= ceil(sum_c |count_a(c)-count_b(c)| / 2)`` refines M2.  Both hold
     for insertion, deletion, substitution and adjacent transposition.

   Prefix/suffix and higher-order n-gram pruning are deliberately NOT used:
   they are not sound for edit distance and would introduce false negatives.
   Hostname suffix login (wildcard assets) is an exact indexed check, not an
   approximation.

The exhaustive matcher remains available via ``brand_matching.match_reference``;
this module's job is only to prove that the candidate set is a sound superset.
"""
from __future__ import annotations

import hashlib
import json
import math
import re
from collections import Counter, OrderedDict
from dataclasses import dataclass
from typing import Any, Callable, Iterable, Mapping

from core.identity import parse_domain_identity, scripts_in

from .contracts import BrandProfile
from .normalization import NormalizedObservation, normalize_entity

FROZEN_SCHEMA_VERSION = "die05b-frozen-v1"
PREFILTER_SCHEMA_VERSION = "die05b-prefilter-v1"
DEFAULT_CACHE_SIZE = 32

# The fingerprint deliberately excludes ``BrandProfile.metadata``: the matcher
# never reads it, so changes to it cannot affect any score.


def name_terms(text: str) -> tuple[str, ...]:
    """Lexical terms from a brand name; identical to the reference helper."""
    folded = text.casefold().strip()
    if not folded:
        return ()
    tokens = tuple(
        token for token in re.split(r"[^\w]+", folded, flags=re.UNICODE) if token
    )
    return tuple(dict.fromkeys(item for item in (folded,) + tokens if item))


def _canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


_FINGERPRINT_CACHE: OrderedDict[tuple[Any, ...], str] = OrderedDict()
_MAX_FINGERPRINTS = 256


def brand_fingerprint(
    brand: BrandProfile, *, policy_version: str, algorithm_fingerprint: str
) -> str:
    """Versioned, hashed identity of every matching-relevant brand field."""
    fields = (
        brand.brand_id, brand.primary_name, brand.primary_domain,
        tuple(brand.aliases), tuple(brand.approved_assets),
        tuple(brand.known_exclusions), tuple(brand.scripts),
        policy_version, algorithm_fingerprint,
    )
    cached = _FINGERPRINT_CACHE.get(fields)
    if cached is not None:
        _FINGERPRINT_CACHE.move_to_end(fields)
        return cached
    payload = {
        "version": FROZEN_SCHEMA_VERSION,
        "policy_version": policy_version,
        "algorithm": algorithm_fingerprint,
        "fields": {
            "brand_id": brand.brand_id,
            "primary_name": brand.primary_name,
            "primary_domain": brand.primary_domain,
            "aliases": list(brand.aliases),
            "approved_assets": list(brand.approved_assets),
            "known_exclusions": list(brand.known_exclusions),
            "scripts": list(brand.scripts),
        },
    }
    digest = hashlib.sha256(_canonical_json(payload).encode("utf-8")).hexdigest()
    _FINGERPRINT_CACHE[fields] = digest
    if len(_FINGERPRINT_CACHE) > _MAX_FINGERPRINTS:
        _FINGERPRINT_CACHE.popitem(last=False)
    return digest


@dataclass(frozen=True, slots=True)
class FrozenAsset:
    """A pre-normalized known exclusion or approved asset.

    ``matches`` is a literal replay of ``brand_matching._matches_asset`` using
    values computed once at freeze time instead of once per observation.
    """

    original_folded: str
    canonical_hostname: str
    registrable_domain: str
    wildcard_input: bool

    def matches(self, subject: NormalizedObservation) -> bool:
        if not self.canonical_hostname:
            return self.original_folded == subject.original.casefold()
        if self.canonical_hostname == subject.canonical_hostname:
            return True
        if (
            self.registrable_domain
            and self.registrable_domain == subject.registrable_domain
        ):
            return True
        if self.wildcard_input and subject.canonical_hostname.endswith(
            "." + self.canonical_hostname
        ):
            return True
        return False


def freeze_asset(value: str) -> FrozenAsset:
    normalized = normalize_entity(value)
    return FrozenAsset(
        original_folded=normalized.original.casefold(),
        canonical_hostname=normalized.canonical_hostname,
        registrable_domain=normalized.registrable_domain,
        wildcard_input=normalized.wildcard_input,
    )


@dataclass(frozen=True, slots=True)
class FrozenBrand:
    """All brand-derived matching inputs, computed once and never mutated."""

    brand_id: str
    domain_full: str
    domain_core: str
    domain_skeleton: str
    exact_terms: frozenset[str]
    lexical_terms: tuple[str, ...]
    alias_skeletons: tuple[str, ...]
    exclusions: tuple[FrozenAsset, ...]
    approved: tuple[FrozenAsset, ...]
    scripts: frozenset[str]
    term_lengths: frozenset[int]
    term_bags: Mapping[str, Counter[str]]
    fingerprint: str


@dataclass(frozen=True, slots=True)
class BrandIndex:
    """Frozen brands plus the exact indexes used by the prefilter."""

    brands: tuple[FrozenBrand, ...]
    by_domain_full: Mapping[str, tuple[int, ...]]
    by_exact_term: Mapping[str, tuple[int, ...]]
    by_skeleton: Mapping[str, tuple[int, ...]]
    by_term_length: Mapping[int, tuple[int, ...]]
    by_asset_hostname: Mapping[str, tuple[int, ...]]
    by_asset_registrable: Mapping[str, tuple[int, ...]]
    by_asset_original: Mapping[str, tuple[int, ...]]
    wildcard_assets: tuple[tuple[str, int], ...]
    schema_version: str
    cache_key: str


_BRAND_CACHE: OrderedDict[str, BrandIndex] = OrderedDict()


def _add(mapping: dict[str, list[int]], key: str, value: int) -> None:
    if key:
        mapping.setdefault(key, []).append(value)


def freeze_brand(
    brand: BrandProfile, *, policy_version: str, algorithm_fingerprint: str
) -> FrozenBrand:
    """Replay the reference brand-term derivation exactly, once."""
    domain = parse_domain_identity(brand.primary_domain)
    domain_full = domain.icann_registrable_domain or domain.canonical_hostname
    domain_core = domain_full.split(".", 1)[0] if domain_full else ""

    terms: list[str] = []
    alias_skeletons: list[str] = []
    alias_cores: list[str] = []
    scripts: set[str] = set(domain.scripts)
    for name in (brand.primary_name,) + tuple(brand.aliases):
        terms.extend(name_terms(name))
        scripts.update(scripts_in(name))
        alias_domain = parse_domain_identity(name)
        if alias_domain.icann_registrable_domain:
            alias_core = alias_domain.icann_registrable_domain.split(".", 1)[0]
            alias_cores.append(alias_core)
            alias_skeletons.append(alias_domain.confusable_skeleton)

    exact_tuple = tuple(
        dict.fromkeys(
            item for item in (domain_core,) + tuple(terms) + tuple(alias_cores) if item
        )
    )
    lexical_tuple = tuple(
        dict.fromkeys(item for item in (domain_core,) + tuple(terms) if item)
    )
    bags = {term: Counter(term) for term in lexical_tuple}
    return FrozenBrand(
        brand_id=brand.brand_id,
        domain_full=domain_full,
        domain_core=domain_core,
        domain_skeleton=domain.confusable_skeleton,
        exact_terms=frozenset(exact_tuple),
        lexical_terms=lexical_tuple,
        alias_skeletons=tuple(
            dict.fromkeys(item for item in alias_skeletons if item)
        ),
        exclusions=tuple(freeze_asset(v) for v in brand.known_exclusions),
        approved=tuple(freeze_asset(v) for v in brand.approved_assets),
        scripts=frozenset(scripts),
        term_lengths=frozenset(len(term) for term in lexical_tuple),
        term_bags=bags,
        fingerprint=brand_fingerprint(
            brand, policy_version=policy_version,
            algorithm_fingerprint=algorithm_fingerprint,
        ),
    )


def freeze_brands(
    brands: Iterable[BrandProfile],
    *,
    policy_version: str,
    algorithm_fingerprint: str,
) -> BrandIndex:
    """Freeze a brand list once; identical lists reuse the cached index."""
    profiles = tuple(brands)
    per_brand = tuple(
        brand_fingerprint(
            brand, policy_version=policy_version,
            algorithm_fingerprint=algorithm_fingerprint,
        )
        for brand in profiles
    )
    payload = "|".join((
        FROZEN_SCHEMA_VERSION, policy_version, algorithm_fingerprint,
        *per_brand,
    ))
    cache_key = hashlib.sha256(payload.encode("utf-8")).hexdigest()
    cached = _BRAND_CACHE.get(cache_key)
    if cached is not None:
        _BRAND_CACHE.move_to_end(cache_key)
        return cached

    frozen = tuple(
        freeze_brand(
            brand, policy_version=policy_version,
            algorithm_fingerprint=algorithm_fingerprint,
        )
        for brand in profiles
    )
    by_domain: dict[str, list[int]] = {}
    by_exact: dict[str, list[int]] = {}
    by_skeleton: dict[str, list[int]] = {}
    by_length: dict[int, list[int]] = {}
    by_host: dict[str, list[int]] = {}
    by_reg: dict[str, list[int]] = {}
    by_original: dict[str, list[int]] = {}
    wildcards: list[tuple[str, int]] = []
    for index, brand in enumerate(frozen):
        _add(by_domain, brand.domain_full, index)
        for term in brand.exact_terms:
            _add(by_exact, term, index)
        _add(by_skeleton, brand.domain_skeleton, index)
        for skeleton in brand.alias_skeletons:
            _add(by_skeleton, skeleton, index)
        for length in brand.term_lengths:
            by_length.setdefault(length, []).append(index)
        for asset in brand.exclusions + brand.approved:
            _add(by_host, asset.canonical_hostname, index)
            _add(by_reg, asset.registrable_domain, index)
            if not asset.canonical_hostname:
                _add(by_original, asset.original_folded, index)
            if asset.wildcard_input and asset.canonical_hostname:
                wildcards.append((asset.canonical_hostname, index))

    def tuple_map(source: dict[Any, list[int]]) -> dict[Any, tuple[int, ...]]:
        return {key: tuple(dict.fromkeys(values)) for key, values in source.items()}

    index_value = BrandIndex(
        brands=frozen,
        by_domain_full=tuple_map(by_domain),
        by_exact_term=tuple_map(by_exact),
        by_skeleton=tuple_map(by_skeleton),
        by_term_length=tuple_map(by_length),
        by_asset_hostname=tuple_map(by_host),
        by_asset_registrable=tuple_map(by_reg),
        by_asset_original=tuple_map(by_original),
        wildcard_assets=tuple(dict.fromkeys(wildcards)),
        schema_version=FROZEN_SCHEMA_VERSION,
        cache_key=cache_key,
    )
    _BRAND_CACHE[cache_key] = index_value
    if len(_BRAND_CACHE) > DEFAULT_CACHE_SIZE:
        _BRAND_CACHE.popitem(last=False)
    return index_value


def _length_window(core_length: int, threshold: float) -> range:
    """Generous integer window of term lengths that could reach ``threshold``.

    Widening by one on each side removes any floating-point boundary risk;
    pruning only ever removes provably impossible lengths.
    """
    if core_length <= 0:
        return range(0)
    low = max(1, int(math.floor(threshold * core_length - 1e-9)) - 1)
    high = int(math.ceil(core_length / threshold + 1e-9)) + 1
    return range(low, high + 1)


def _bag_bound_passes(
    core_bag: Counter[str], term: str, term_bag: Counter[str],
    core_length: int, threshold: float,
) -> bool:
    """Sound multiset lower bound on Damerau-Levenshtein distance."""
    maximum = max(core_length, len(term))
    limit = (1.0 - threshold) * maximum + 1e-9
    largest = 0
    total = 0
    for char, count in core_bag.items():
        delta = count - term_bag.get(char, 0)
        if delta < 0:
            delta = -delta
        if delta > largest:
            largest = delta
            if largest > limit:
                return False
        total += delta
        if total > 2.0 * limit + 1e-9:
            return False
    for char, count in term_bag.items():
        if char in core_bag:
            continue
        delta = count
        if delta > largest:
            largest = delta
            if largest > limit:
                return False
        total += delta
        if total > 2.0 * limit + 1e-9:
            return False
    return max(largest, (total + 1) // 2) <= limit


def bounds_allow(
    core: str,
    term: str,
    *,
    threshold: float,
    core_bag: Counter[str],
    term_bag: Counter[str],
    length_low: int | None = None,
    length_high: int | None = None,
) -> bool:
    """True unless a proven bound rules out similarity >= ``threshold``.

    Used both by the prefilter and by detailed matching, so the two can never
    disagree about which terms are reachable.
    """
    core_length = len(core)
    if core_length == 0:
        # similarity_ratio("", "") is 1.0; the reference matcher rejects an
        # empty core earlier, but keep this helper sound on its own terms.
        return term == ""
    if length_low is None or length_high is None:
        window = _length_window(core_length, threshold)
        length_low, length_high = window.start, window.stop - 1
    if len(term) < length_low or len(term) > length_high:
        return False
    return _bag_bound_passes(core_bag, term, term_bag, core_length, threshold)


@dataclass(frozen=True, slots=True)
class CandidateResult:
    """Sound candidate brands plus every M2 term proven reachable for them."""

    indices: tuple[int, ...]
    # None means "no prefilter narrowing": evaluate every term with bounds.
    reachable_terms: Mapping[int, frozenset[str]] | None


def candidate_result(
    index: BrandIndex,
    subject: NormalizedObservation,
    *,
    strategies: frozenset[str],
    threshold: float,
    is_generic_or_short: Callable[[str], bool],
    authorized_context: bool,
    core_token: str,
    labels: tuple[str, ...],
) -> CandidateResult:
    """Return a sound superset of brand indices that can affect the result."""
    total = len(index.brands)
    if authorized_context:
        # Every brand is authorized by subject metadata and scores 1.0; dropping
        # any of them would change multi-brand ambiguity.
        return CandidateResult(tuple(range(total)), None)

    hits: set[int] = set()
    registrable = subject.registrable_domain
    registrable_labels = tuple(registrable.split(".")) if registrable else ()

    # M1 (and any reason that can zero or abstain a match).  A label that is
    # part of the registrable domain cannot yield the ambiguous hosted case.
    if registrable:
        hits.update(index.by_domain_full.get(registrable, ()))
    if core_token:
        hits.update(index.by_exact_term.get(core_token, ()))
    for label in labels:
        if label and label not in registrable_labels:
            hits.update(index.by_exact_term.get(label, ()))

    # M3.
    if subject.confusable_skeleton:
        hits.update(index.by_skeleton.get(subject.confusable_skeleton, ()))

    # Exclusions and approved assets decide scores independently of M1/M2/M3.
    if subject.canonical_hostname:
        hits.update(index.by_asset_hostname.get(subject.canonical_hostname, ()))
    if registrable:
        hits.update(index.by_asset_registrable.get(registrable, ()))
    hits.update(index.by_asset_original.get(subject.original.casefold(), ()))
    for hostname, brand_index in index.wildcard_assets:
        if subject.canonical_hostname.endswith("." + hostname):
            hits.add(brand_index)

    # M2: only lengths and character multisets that can reach the threshold.
    reachable: dict[int, set[str]] = {}
    if "M2" in strategies and core_token and not is_generic_or_short(core_token):
        core_bag = Counter(core_token)
        window = _length_window(len(core_token), threshold)
        length_low, length_high = window.start, window.stop - 1
        bounds_cache: dict[str, bool] = {}
        for length in window:
            for brand_index in index.by_term_length.get(length, ()):
                brand = index.brands[brand_index]
                for term in brand.lexical_terms:
                    allowed = bounds_cache.get(term)
                    if allowed is None:
                        allowed = bounds_allow(
                            core_token, term, threshold=threshold,
                            core_bag=core_bag, term_bag=brand.term_bags[term],
                            length_low=length_low, length_high=length_high,
                        )
                        bounds_cache[term] = allowed
                    if allowed:
                        hits.add(brand_index)
                        reachable.setdefault(brand_index, set()).add(term)

    return CandidateResult(
        tuple(sorted(hits)),
        {key: frozenset(value) for key, value in reachable.items()},
    )


def candidate_indices(
    index: BrandIndex,
    subject: NormalizedObservation,
    **kwargs: Any,
) -> tuple[int, ...]:
    """Convenience wrapper returning only the candidate brand indices."""
    return candidate_result(index, subject, **kwargs).indices


__all__ = [
    "FROZEN_SCHEMA_VERSION", "PREFILTER_SCHEMA_VERSION", "FrozenAsset",
    "FrozenBrand", "BrandIndex", "freeze_asset", "freeze_brand",
    "freeze_brands", "brand_fingerprint", "name_terms", "candidate_indices",
    "candidate_result", "CandidateResult", "bounds_allow",
]
