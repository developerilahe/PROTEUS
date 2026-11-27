"""Failure analysis of independent misses using frozen CP9.2B diagnostics."""
from __future__ import annotations

from core.normalize import to_ascii

from tests.cp92a import schema
from tests.cp92b import failure_analysis as b_failure
from tests.cp92c import freeze


def analyse(samples: list[dict], candidates_by_brand: dict[str, set[str]],
            *, cohort: str) -> dict:
    freeze.verify()
    categories = {name: 0 for name in b_failure.CATEGORIES}
    rows: list[dict] = []
    for item in samples:
        if item["domain"] in candidates_by_brand.get(item["official_domain"], set()):
            continue
        frozen = schema.DatasetSample(
            source_id="phreshphish-v1.0.1",
            sample_id=item["sha256"],
            domain=item["domain"],
            original_domain=item["original_host"],
            label=schema.PHISHING,
            label_source="phreshphish:target-label",
            observed_at=item["observed_at"],
            brand_id=item["brand"],
            official_domain=item["official_domain"],
            license_status="APPROVED FOR EVALUATION",
        )
        trace = b_failure._stage_trace(item["domain"], item["official_domain"])
        category, reason = b_failure._root_cause(
            frozen, trace, float(item["similarity"])
        )
        categories[category] += 1
        rows.append({
            "domain": item["domain"],
            "official_domain": item["official_domain"],
            "brand": item["brand"],
            "similarity": item["similarity"],
            "root_cause": category,
            "reason": reason,
        })
    return {
        "cohort": cohort,
        "missed": len(rows),
        "root_cause_counts": categories,
        "cases": rows,
        "note": "frozen CP9.2B diagnostic; no generator rule was changed",
    }
