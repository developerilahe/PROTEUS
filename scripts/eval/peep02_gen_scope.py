#!/usr/bin/env python
"""PEEP-02-FINAL: Generation-scope analysis.

Classifies PhreshPhish phishing domains by impersonation technique
to determine generator coverage vs. out-of-scope positives.
"""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path

import pyarrow.parquet as pq

sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))
from core.permutations import generate, GLOBAL_CANDIDATE_CAP

DATA_DIR = Path(os.environ.get("PEEP_DATA_DIR", "C:/Users/hm/AppData/Local/Temp/opencode"))
OUT_DIR = Path("docs/peep/manifests")
OUT_DIR.mkdir(parents=True, exist_ok=True)


def classify_scope(domain: str, brand: str) -> str:
    """Classify a phishing domain's impersonation technique relative to brand."""
    brand_lower = brand.lower().split()[0]
    domain_lower = domain.lower()
    # Check if brand name appears in domain
    if brand_lower in domain_lower:
        # Check for context tokens
        for ctx in ["login", "verify", "secure", "account", "support"]:
            if ctx in domain_lower and brand_lower in domain_lower:
                return "brand_plus_context"
        # Check for hyphenation
        if "-" in domain_lower and brand_lower in domain_lower:
            return "lexical_typo"
        # Check for TLD substitution
        if brand_lower + "." in domain_lower and not domain_lower.endswith(brand_lower + ".com"):
            return "tld_substitution"
        return "lexical_typo"
    # Check for homograph/unicode
    try:
        if any(ord(c) > 127 for c in domain):
            return "unicode_homograph"
    except Exception:
        pass
    # Check for subdomain
    parts = domain_lower.split(".")
    if len(parts) > 2 and brand_lower in parts[0]:
        return "subdomain_impersonation"
    # URL path impersonation (domain doesn't contain brand)
    if brand_lower not in domain_lower:
        # Could be shared hosting or compromised domain
        if any(tld in domain_lower for tld in [".xyz", ".top", ".click", ".icu", ".tk"]):
            return "shared_hosting"
        return "unknown_compromised"
    return "unknown"


def main():
    path = DATA_DIR / "die16b2-phreshphish-train-001.parquet"
    t = pq.read_table(path, columns=["url", "label", "target"])
    # Filter to non-test domains
    test_domains = set()
    for shard in ["die16b2-phreshphish-test-001.parquet", "die16b2-phreshphish-test-002.parquet"]:
        tt = pq.read_table(DATA_DIR / shard, columns=["url"])
        for i in range(tt.num_rows):
            url = tt.column("url")[i].as_py()
            domain = url.split("//")[-1].split("/")[0].split(":")[0] if "//" in url else url.split("/")[0]
            test_domains.add(domain.lower())

    # Collect phishing domains by brand
    brand_phish: dict[str, list[str]] = {}
    for i in range(t.num_rows):
        if t.column("label")[i].as_py() != "phish":
            continue
        url = t.column("url")[i].as_py()
        domain = url.split("//")[-1].split("/")[0].split(":")[0] if "//" in url else url.split("/")[0]
        if domain.lower() in test_domains:
            continue
        target = t.column("target")[i].as_py()
        if target:
            brand_phish.setdefault(target, []).append(domain.lower())

    # Classify scopes
    scope_counts: dict[str, int] = {}
    brand_results = {}
    total_phish = 0
    for brand, domains in brand_phish.items():
        scopes: dict[str, int] = {}
        for d in domains:
            scope = classify_scope(d, brand)
            scopes[scope] = scopes.get(scope, 0) + 1
            scope_counts[scope] = scope_counts.get(scope, 0) + 1
        brand_results[brand] = {"domains": len(domains), "scopes": scopes}
        total_phish += len(domains)

    # Generator scope coverage
    gen_scopes = {"lexical_typo", "tld_substitution", "brand_plus_context",
                  "unicode_homograph", "subdomain_impersonation"}
    in_scope = sum(v for k, v in scope_counts.items() if k in gen_scopes)
    out_of_scope = total_phish - in_scope

    result = {
        "total_phishing_domains": total_phish,
        "distinct_brands": len(brand_phish),
        "scope_distribution": scope_counts,
        "in_generator_scope": in_scope,
        "out_of_generator_scope": out_of_scope,
        "generator_scope_pct": round(100 * in_scope / total_phish, 2) if total_phish else 0,
        "top_brands": {b: brand_results[b] for b in sorted(brand_phish, key=lambda x: -len(brand_phish[x]))[:20]},
    }

    out = OUT_DIR / "peep02_gen_scope.json"
    with open(out, "w") as f:
        json.dump(result, f, indent=2)
    print(json.dumps({k: v for k, v in result.items() if k != "top_brands"}, indent=2))


if __name__ == "__main__":
    main()
