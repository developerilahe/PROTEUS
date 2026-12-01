"""Independent failure analysis of CP9.2A candidate-discovery misses.

Every miss is traced through the production generation stages: raw technique
output, validity filter, per-technique cap, deduplication, ranking/global cap.
Root causes use the eight categories required by CP9.2B. Eligibility review is
reported separately and never replaces the frozen CP9.2A cohort.
"""
from __future__ import annotations

from pathlib import Path

from core import permutations as production
from core.discovery.deduplication import deduplicate_candidates
from core.normalize import is_valid_domain, to_ascii
from core.similarity import similarity_ratio

from tests.cp92a import candidate_eval, dataset, schema

CATEGORIES = (
    "1_existing_technique_defect",
    "2_existing_cap_or_ranking_limit",
    "3_missing_bounded_lexical_transformation",
    "4_missing_bounded_affix_or_combosquat_transformation",
    "5_missing_bounded_tld_substitution",
    "6_brand_reference_or_dataset_mapping_issue",
    "7_outside_generation_scope",
    "8_ambiguous_or_unsupported",
)


def _label(domain: str) -> str:
    return to_ascii(domain).split(".")[0]


def _stage_trace(domain: str, official: str) -> dict:
    """Trace where a domain is lost by the production generation pipeline."""
    label, tld = production._base_brand(official)
    raw: list[tuple[str, str]] = []
    for generator in production._GENERATORS:
        for candidate in generator(label, tld):
            raw.append((generator.__name__, candidate.domain))
    raw_hits = [name for name, value in raw if value == domain]
    valid = [value for _, value in raw if is_valid_domain(value)]
    valid_hits = domain in valid

    capped: list[str] = []
    per_technique: dict[str, int] = {}
    for generator in production._GENERATORS:
        emitted = 0
        for candidate in generator(label, tld):
            if not is_valid_domain(candidate.domain):
                continue
            if emitted >= production.TECHNIQUE_CANDIDATE_CAP:
                continue
            emitted += 1
            per_technique[candidate.technique] = per_technique.get(candidate.technique, 0) + 1
            capped.append(candidate.domain)
    capped_hits = domain in capped
    deduped = [item.domain for item in deduplicate_candidates(
        [item for item in production.generate(official, max_candidates=10_000,
                                              rank_by_similarity=False)]
    )]
    final = [item.domain for item in production.generate(
        official, max_candidates=production.GLOBAL_CANDIDATE_CAP,
        rank_by_similarity=True,
    )]
    observed_tld = domain.rsplit(".", 1)[-1]
    composed = sorted({
        generator.__name__
        for generator in production._GENERATORS
        for candidate in generator(label, observed_tld)
        if candidate.domain == domain
    })
    return {
        "composed_at_observed_tld": composed,
        "raw_technique_hits": sorted(set(raw_hits)),
        "present_after_validity": valid_hits,
        "present_after_technique_cap": capped_hits,
        "present_after_deduplication": domain in deduped,
        "present_in_top_2000": domain in final,
        "candidate_count_before_global_cap": len(deduped),
        "candidate_count_after_global_cap": len(final),
    }


def _supported_tlds(official: str) -> set[str]:
    """TLDs the production engine can emit for this brand.

    The TLD-swap generator deliberately drops the official TLD, but every other
    technique emits on it, so it is still a supported TLD for this brand.
    """
    label, tld = production._base_brand(official)
    return {tld} | {
        item.domain.rsplit(".", 1)[-1]
        for item in production._gen_tld_sub(label, tld)
    }


def _root_cause(sample: schema.DatasetSample, trace: dict, similarity: float) -> tuple[str, str]:
    """Assign exactly one root-cause category and explain the evidence."""
    official = sample.official_domain or ""
    label = _label(official)
    observed_label = _label(sample.domain)
    brand = sample.brand_id or ""

    if brand and _label(brand) != label and (
        observed_label.startswith(_label(brand)) or _label(brand) in observed_label
    ):
        return (
            CATEGORIES[5],
            f"dataset brand identifier '{brand}' diverges from official label "
            f"'{label}'; sample resembles the identifier, not the official domain",
        )

    if trace["raw_technique_hits"]:
        if not trace["present_after_validity"]:
            return CATEGORIES[0], "technique emitted the domain but validity rejected it"
        if not trace["present_after_technique_cap"]:
            return CATEGORIES[1], "emitted but discarded by a technique cap"
        if not trace["present_after_deduplication"]:
            return CATEGORIES[1], "emitted but removed by deduplication"
        if not trace["present_in_top_2000"]:
            return CATEGORIES[1], "generated but ranked below the global cap"
        return CATEGORIES[0], "generated yet absent from the final pool"

    observed_tld = sample.domain.rsplit(".", 1)[-1]
    if observed_tld not in _supported_tlds(official):
        return (
            CATEGORIES[4],
            f"observed TLD '.{observed_tld}' is outside the fixed curated TLD set",
        )

    if observed_label.startswith(label) or observed_label.endswith(label):
        return (
            CATEGORIES[3],
            "required affix/combosquat token is absent from the bounded lexicon",
        )
    if len(observed_label) >= 3 and similarity >= 0.70:
        return (
            CATEGORIES[2],
            "required letter substitution/repetition/transposition is not in "
            "the bounded ASCII transformation set",
        )
    return CATEGORIES[7], "no defensible bounded transformation identified"


def _eligibility_review(samples: list[schema.DatasetSample], scoped: list, counts: dict) -> dict:
    official_domains = {
        sample.official_domain for sample in samples if sample.official_domain
    }
    multi_label = sum(
        1 for domain in official_domains if domain.count(".") >= 2
    )
    idn_samples = sum(
        1 for sample in samples if to_ascii(sample.domain) != sample.domain
    )
    aliases = sorted({
        f"{sample.brand_id}->{sample.official_domain}"
        for sample in samples
        if sample.brand_id and sample.official_domain
        and _label(sample.brand_id) != _label(sample.official_domain)
    })
    timestamps = sorted(
        sample.observed_at for sample in samples if sample.observed_at
    )
    threshold_sensitivity = []
    for threshold in (0.60, 0.65, 0.70, 0.75, 0.80):
        sensitive_scoped, _ = candidate_eval.scope_samples(
            samples, threshold=threshold
        )
        generated = sum(
            1 for item in sensitive_scoped
            if item.sample.domain in {
                c.domain for c in production.generate(
                    item.sample.official_domain or "",
                    max_candidates=production.GLOBAL_CANDIDATE_CAP,
                    rank_by_similarity=True,
                )
            }
        )
        threshold_sensitivity.append({
            "threshold": threshold,
            "eligible": len(sensitive_scoped),
            "generated": generated,
            "recall": (generated / len(sensitive_scoped)) if sensitive_scoped else None,
        })
    return {
        "baseline_cohort_preserved": True,
        "baseline_eligible": len(scoped),
        "multi_label_public_suffix_official_domains": multi_label,
        "idn_normalized_samples": idn_samples,
        "brand_alias_mappings": aliases,
        "shared_hosting_excluded": counts["phishing_subdomain_shared_hosting"],
        "without_official_domain": counts["phishing_without_official_domain"],
        "duplicates_removed": None,  # filled by caller from dataset metadata
        "conflicting_domains": None,
        "observation_window": [timestamps[0], timestamps[-1]] if timestamps else [],
        "threshold_sensitivity": threshold_sensitivity,
        "threshold_note": "sensitivity only; the frozen 0.70 cohort and its "
                          "metrics are preserved unchanged",
    }


def analyze(data_dir: Path) -> dict:
    loaded = dataset.load_samples(data_dir)
    samples = loaded["samples"]
    scoped, counts = candidate_eval.scope_samples(samples)
    rows: list[dict] = []
    category_counts = {category: 0 for category in CATEGORIES}

    for item in scoped:
        sample = item.sample
        produced = production.generate(
            sample.official_domain or "",
            max_candidates=production.GLOBAL_CANDIDATE_CAP,
            rank_by_similarity=True,
        )
        if sample.domain in {candidate.domain for candidate in produced}:
            continue
        trace = _stage_trace(sample.domain, sample.official_domain or "")
        category, reason = _root_cause(sample, trace, item.similarity)
        category_counts[category] += 1
        rows.append({
            "sample_id": sample.sample_id,
            "domain": sample.domain,
            "official_domain": sample.official_domain,
            "brand_id": sample.brand_id,
            "label": sample.label,
            "observed_at": sample.observed_at,
            "similarity": item.similarity,
            "observed_tld": sample.domain.rsplit(".", 1)[-1],
            "root_cause": category,
            "reason": reason,
            "trace": trace,
        })

    review = _eligibility_review(samples, scoped, counts)
    review["duplicates_removed"] = loaded["duplicates_removed"]
    review["conflicting_domains"] = len(loaded["conflicting_domains"])
    return {
        "schema_version": "cp92b-failure-analysis-1",
        "source_id": loaded["source_id"],
        "snapshot_sha256": loaded["snapshot_sha256"],
        "cutoff": loaded["cutoff"],
        "baseline_cohort": counts,
        "miss_count": len(rows),
        "root_cause_counts": category_counts,
        "misses": rows,
        "eligibility_review": review,
    }
