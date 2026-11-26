"""Task A — candidate discovery coverage against labeled malicious lookalikes.

Calls the production generator only. Eligibility is decided before generator
output is consulted, so a miss cannot be reclassified as out-of-scope after the
fact. Branded domains hosted on shared infrastructure are excluded by rule and
reported separately; they are not counted as generator misses.
"""
from __future__ import annotations

from dataclasses import dataclass

from core.normalize import to_ascii
from core.permutations import generate
from core.similarity import similarity_ratio

from . import dataset, metrics, schema

MAX_CANDIDATES = 2000
RECALL_K = 250


@dataclass(frozen=True)
class ScopedSample:
    sample: schema.DatasetSample
    similarity: float


def _label_of(domain: str) -> str:
    return to_ascii(domain).split(".")[0]


def scope_samples(
    samples: list[schema.DatasetSample],
    *,
    threshold: float = dataset.LOOKALIKE_SIMILARITY_THRESHOLD,
) -> tuple[list[ScopedSample], dict]:
    """Scope phishing samples to registrable, brand-named lexical lookalikes."""
    scoped: list[ScopedSample] = []
    counts = {
        "total": len(samples),
        "phishing": 0,
        "benign": 0,
        "phishing_subdomain_shared_hosting": 0,
        "phishing_without_official_domain": 0,
        "phishing_official_domain": 0,
        "phishing_non_lookalike": 0,
        "lookalike_eligible": 0,
    }
    for sample in samples:
        if sample.label == schema.BENIGN:
            counts["benign"] += 1
            continue
        if sample.label != schema.PHISHING:
            continue
        counts["phishing"] += 1
        original = sample.original_domain or sample.domain
        if original != sample.domain:
            counts["phishing_subdomain_shared_hosting"] += 1
            continue
        if not sample.official_domain:
            counts["phishing_without_official_domain"] += 1
            continue
        if sample.domain == sample.official_domain:
            counts["phishing_official_domain"] += 1
            continue
        score = similarity_ratio(
            _label_of(sample.domain), _label_of(sample.official_domain)
        )
        if score < threshold:
            counts["phishing_non_lookalike"] += 1
            continue
        counts["lookalike_eligible"] += 1
        scoped.append(ScopedSample(sample, round(score, 4)))
    return scoped, counts


def _failure_category(sample: schema.DatasetSample, generated_labels: set[str]) -> str:
    """Categorize an unmatched sample using only pre-generation facts."""
    if _label_of(sample.domain) == _label_of(sample.official_domain or ""):
        return "tld_substitution_not_in_generator"
    if _label_of(sample.official_domain or "") in _label_of(sample.domain):
        return "affix_or_combosquat_not_generated"
    if _label_of(sample.domain) in _label_of(sample.official_domain or ""):
        return "omission_or_abbreviation_not_generated"
    if generated_labels:
        return "lexical_variant_not_generated"
    return "unsupported_or_cap_limited"


def evaluate(samples: list[schema.DatasetSample]) -> dict:
    scoped, scope_counts = scope_samples(samples)
    generated_by_brand: dict[str, list] = {}
    ranks: list[int | None] = []
    details: list[dict] = []
    failures: dict[str, int] = {}

    for item in scoped:
        official = item.sample.official_domain or ""
        if official not in generated_by_brand:
            generated_by_brand[official] = generate(
                official, max_candidates=MAX_CANDIDATES, rank_by_similarity=True
            )
        candidates = generated_by_brand[official]
        domains = [candidate.domain for candidate in candidates]
        by_domain = {domain: index for index, domain in enumerate(domains)}
        rank = by_domain.get(item.sample.domain)
        ranks.append(rank)
        if rank is None:
            category = _failure_category(
                item.sample, {_label_of(domain) for domain in domains}
            )
            failures[category] = failures.get(category, 0) + 1
        details.append({
            "domain": item.sample.domain,
            "official_domain": official,
            "brand_id": item.sample.brand_id,
            "similarity": item.similarity,
            "rank": rank,
            "technique": candidates[rank].technique if rank is not None else None,
            "generated": rank is not None,
        })

    # Branded registrable domains are also reported as a lower-bound coverage
    # figure. Most are compromised hosts, so misses there are NOT generation
    # failures and must not be read as recall of lookalike discovery.
    branded = [
        sample for sample in samples
        if sample.label == schema.PHISHING
        and sample.official_domain
        and (sample.original_domain or sample.domain) == sample.domain
        and sample.domain != sample.official_domain
    ]
    all_ranks: list[int | None] = []
    for sample in branded:
        official = sample.official_domain or ""
        if official not in generated_by_brand:
            generated_by_brand[official] = generate(
                official, max_candidates=MAX_CANDIDATES, rank_by_similarity=True
            )
        domains = [candidate.domain for candidate in generated_by_brand[official]]
        all_ranks.append(domains.index(sample.domain) if sample.domain in domains else None)

    technique_hits: dict[str, int] = {}
    for detail in details:
        if detail["technique"]:
            technique = detail["technique"]
            technique_hits[technique] = technique_hits.get(technique, 0) + 1

    return {
        "task": "A_candidate_discovery",
        "production_generator": {
            "function": "core.permutations.generate",
            "max_candidates": MAX_CANDIDATES,
            "rank_by_similarity": True,
        },
        "eligibility": {
            "threshold": dataset.LOOKALIKE_SIMILARITY_THRESHOLD,
            "rule": "phishing label from dataset + named brand + registrable "
                    "(not shared-hosting subdomain) + pre-registered lexical "
                    "similarity >= threshold; decided before generation",
            "counts": scope_counts,
        },
        "recall_at_250": metrics.recall_at(ranks, RECALL_K),
        "recall_at_2000": metrics.recall_at(ranks, MAX_CANDIDATES),
        "technique_hits": dict(sorted(technique_hits.items())),
        "failure_categories": dict(sorted(failures.items())),
        "lower_bound_all_branded_registrable": {
            "note": "Includes compromised/non-lookalike domains; not a recall "
                    "figure for lookalike discovery.",
            **metrics.recall_at(all_ranks, MAX_CANDIDATES),
        },
        "brands_generated": len(generated_by_brand),
        "matched": [detail for detail in details if detail["generated"]],
        "missed": [detail for detail in details if not detail["generated"]],
    }
