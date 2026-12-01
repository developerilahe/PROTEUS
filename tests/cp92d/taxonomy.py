"""Discovery-category taxonomy for previously evaluated historical samples.

Categories may overlap. Content-based impersonation (D) is never inferred from
domain strings; without retained page content it is recorded as UNKNOWN.
"""
from __future__ import annotations

from pathlib import Path

from core.normalize import to_ascii

from tests.cp92a import candidate_eval as a_candidate_eval, dataset as a_dataset
from tests.cp92c import snapshot as c_snapshot

from . import config


def _label(domain: str) -> str:
    return to_ascii(domain).split(".")[0]


def classify(domain: str, original: str, brand: str | None,
             official: str | None, similarity: float) -> dict:
    labels = []
    if similarity >= 0.70:
        labels.append("A")
    brand_token = (brand or "").split("_")[0].casefold()
    label = _label(domain)
    if brand_token and len(brand_token) >= 3 and (
        brand_token in label or label in brand_token
    ):
        if "A" not in labels:
            labels.append("B")
    elif any(token in label for token in config.LURE_TOKENS):
        labels.append("B")
    host = (original or domain).lower()
    if host != domain.lower() or any(marker in host for marker in config.HOSTING_MARKERS):
        labels.append("C")
    return {
        "categories": sorted(labels),
        "content_category": "UNKNOWN",
        "external_intelligence_category": "UNKNOWN",
        "reasons": {
            "A": "pre-registered lexical similarity >= 0.70",
            "B": "brand token or credential/security term in registrable label",
            "C": "subdomain of shared hosting or known cloud/hosting provider",
        },
    }


def _summarise(rows: list[dict]) -> dict:
    counts = {name: 0 for name in config.CATEGORY_DESCRIPTIONS}
    unknown = {"D": 0, "E": 0}
    multi = 0
    for row in rows:
        for category in row["categories"]:
            counts[category] += 1
        if len(row["categories"]) > 1:
            multi += 1
        for category, key in (
            ("D", "content_category"),
            ("E", "external_intelligence_category"),
        ):
            if row[key] == "UNKNOWN":
                unknown[category] += 1
    return {
        "n": len(rows),
        "category_counts": counts,
        "multi_category_samples": multi,
        "unknown_counts": unknown,
        "permutation_addressable": counts["A"],
        "source_dependent": counts["C"],
        "content_dependent": "NOT MEASURABLE",
    }


def analyse(cp92a_data_dir: Path, snapshot_dir: Path) -> dict:
    a = a_dataset.load_samples(cp92a_data_dir)
    scoped, _ = a_candidate_eval.scope_samples(a["samples"])
    a_strict = [item.sample for item in scoped]
    a_branded = [
        sample for sample in a["samples"]
        if sample.label == "PHISHING" and sample.official_domain
        and (sample.original_domain or sample.domain) == sample.domain
    ]

    c = c_snapshot.load(
        snapshot_dir / "independent_snapshot.json",
        cp92a_data_dir=cp92a_data_dir,
    )
    cohorts = {
        "cp92a_strict_lookalikes": a_strict,
        "cp92a_branded_registrable": a_branded,
        "cp92c_strict_lookalikes": c["strict_samples"],
        "cp92c_broader_brand_targeted": c["samples"],
    }
    result: dict[str, dict] = {}
    for name, samples in cohorts.items():
        rows = []
        for sample in samples:
            if isinstance(sample, dict):
                domain = sample["domain"]
                original = sample.get("original_host", domain)
                brand = sample.get("brand")
                official = sample.get("official_domain")
                similarity = float(sample.get("similarity", 0))
            else:
                domain = sample.domain
                original = sample.original_domain or domain
                brand = sample.brand_id
                official = sample.official_domain
                scoped_by_id = {item.sample.domain: item.similarity for item in scoped}
                similarity = scoped_by_id.get(domain, 0.0)
            rows.append({
                "domain": domain,
                **classify(domain, original, brand, official, similarity),
            })
        result[name] = _summarise(rows)
    return {
        "schema_version": "cp92d-taxonomy-1",
        "category_descriptions": config.CATEGORY_DESCRIPTIONS,
        "cohorts": result,
        "limitations": [
            "Content (D) and external-intelligence (E) categories are not "
            "measurable from retained dataset fields; no page content or "
            "successful CT/passive-DNS observations were preserved.",
            "A and B use pre-registered lexical rules; they do not assert "
            "publisher verified brand ownership.",
            "Categories overlap; counts are not required to sum to cohort size.",
        ],
    }
