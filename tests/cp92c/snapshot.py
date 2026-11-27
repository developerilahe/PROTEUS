"""Independent approved snapshot loading, validation and leakage audit."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

from core.normalize import is_valid_domain, registrable_domain, to_ascii

from tests.cp92a import candidate_eval as a_candidate_eval, dataset as a_dataset
from tests.cp92a import fixtures as a_fixtures
from tests.cp92b import fixtures as b_fixtures
from tests.cp92c import brand_reference

SOURCE_ID = "phreshphish-v1.0.1"
APPROVED = "APPROVED"


def _label(domain: str) -> str:
    return to_ascii(domain).split(".")[0]


def load(path: Path, *, cp92a_data_dir: Path) -> dict:
    payload = json.loads(path.read_text(encoding="utf-8"))
    if payload.get("source") != "phreshphish/phreshphish":
        raise ValueError("unapproved dataset source")
    if payload.get("license") != "CC BY 4.0 (anti-phishing research use only)":
        raise ValueError("unexpected license")
    if payload.get("version") != SOURCE_ID:
        raise ValueError("unexpected dataset version")
    file_hash = hashlib.sha256(path.read_bytes()).hexdigest()

    samples: list[dict] = []
    rejected: list[dict] = []
    for item in payload["positives"]:
        domain = item["domain"]
        reasons = []
        if not is_valid_domain(domain):
            reasons.append("invalid_domain")
        if domain != domain.lower():
            reasons.append("domain_not_normalized")
        if not brand_reference.unseen(item["brand"]):
            reasons.append("brand_seen_in_cp92a")
        if item["brand"] not in brand_reference.BRAND_OFFICIAL:
            reasons.append("no_frozen_brand_reference")
        if reasons:
            rejected.append({"domain": domain, "reasons": reasons})
            continue
        samples.append({**item, "registrable": registrable_domain(domain)})

    # Deduplicate by sample hash and by (brand, domain).
    seen_hash: set[str] = set()
    seen_pair: set[tuple[str, str]] = set()
    duplicates = 0
    unique: list[dict] = []
    for item in sorted(samples, key=lambda row: (row["domain"], row["brand"])):
        pair = (item["brand"], item["domain"])
        if item["sha256"] in seen_hash or pair in seen_pair:
            duplicates += 1
            continue
        seen_hash.add(item["sha256"])
        seen_pair.add(pair)
        unique.append(item)

    cp92a = a_dataset.load_samples(cp92a_data_dir)
    scoped, _ = a_candidate_eval.scope_samples(cp92a["samples"])
    a_positive = {item.sample.domain for item in scoped}
    a_all = {sample.domain for sample in cp92a["samples"]}
    a_official = {
        sample.official_domain for sample in cp92a["samples"]
        if sample.official_domain
    }

    exact = [item["domain"] for item in unique if item["domain"] in a_all]
    registrable_overlap = [
        item["domain"] for item in unique
        if item["registrable"] in a_all
    ]
    brand_overlap = sorted({
        item["official_domain"] for item in unique
        if item["official_domain"] in a_official
    })
    a_positive_overlap = [
        item["domain"] for item in unique if item["domain"] in a_positive
    ]
    b_synthetic = (
        {sample.domain for sample in a_fixtures.SAMPLES}
        | set(b_fixtures.POSITIVES) | set(b_fixtures.BENIGN)
    )
    b_synthetic_overlap = sorted({
        item["domain"] for item in unique if item["domain"] in b_synthetic
    })
    frozen_tokens = set()
    for name in (
        "experimental_tlds", "composed_tlds", "token_dictionary",
    ):
        from . import freeze
        manifest = freeze.manifest()
        frozen_tokens.update(manifest[name])

    brand_token_in_frozen_dictionary = sorted({
        item["brand"] for item in unique
        if _label(item["brand"]) in frozen_tokens
        or _label(item["official_domain"]) in frozen_tokens
    })

    overlapping = set(exact) | set(registrable_overlap) | set(b_synthetic_overlap)
    clean = [item for item in unique if item["domain"] not in overlapping]
    strict = [item for item in clean if item.get("strict_lookalike")]
    broader = clean
    brands = sorted({item["brand"] for item in unique})
    strict_brands = sorted({item["brand"] for item in strict})

    return {
        "schema_version": "cp92c-independent-snapshot-1",
        "source_id": payload["source"],
        "source_url": payload["source_url"],
        "version": payload["version"],
        "repo_commit_sha": payload["repo_commit_sha"],
        "license": payload["license"],
        "access_date": payload["access_date"],
        "filter_partial": payload["filter_partial"],
        "file_sha256": file_hash,
        "eligibility": {
            "raw_rows": len(payload["positives"]),
            "accepted_before_leakage_exclusion": len(unique),
            "accepted": len(clean),
            "rejected": rejected,
            "duplicates_removed": duplicates,
            "strict_lookalikes": len(strict),
            "broader_brand_targeted": len(broader),
            "brands": brands,
            "brand_count": len(brands),
            "strict_brands": strict_brands,
            "strict_brand_count": len(strict_brands),
            "strict_threshold": 0.70,
            "label_quality": "publisher-labeled brand impersonation; not "
                             "independently verified page inspection",
        },
        "leakage": {
            "exact_domain_overlap_with_cp92a": exact,
            "registrable_overlap_with_cp92a": registrable_overlap,
            "official_brand_overlap_with_cp92a": brand_overlap,
            "positive_domain_overlap_with_cp92a": a_positive_overlap,
            "domain_overlap_with_cp92b_synthetic": b_synthetic_overlap,
            "brand_token_in_frozen_cp92b_dictionary": brand_token_in_frozen_dictionary,
            "excluded_samples": len(overlapping),
            "excluded_domains": sorted(overlapping),
        },
        "benign_domains": payload["benign_domains"],
        "samples": clean,
        "strict_samples": strict,
        "per_brand_counts": payload["per_brand"],
    }
