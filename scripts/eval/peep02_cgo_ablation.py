#!/usr/bin/env python
"""PEEP-02-CGO: Candidate generation optimization.

Implements improved generation variants and ablation experiments.
"""
from __future__ import annotations

import json
import os
import sys
import time
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))
from core.permutations import generate, GLOBAL_CANDIDATE_CAP, TECHNIQUE_CANDIDATE_CAP

DATA_DIR = Path(os.environ.get("PEEP_DATA_DIR", "C:/Users/hm/AppData/Local/Temp/opencode"))
OUT_DIR = Path("docs/peep/manifests")
OUT_DIR.mkdir(parents=True, exist_ok=True)


# --- Improved generation variants ---

def gen_edit_distance(brand: str, max_edits: int = 2) -> set[str]:
    """Generate edit-distance variants (Levenshtein-based)."""
    brand_clean = "".join(c for c in brand.lower() if c.isalnum())
    if not brand_clean or len(brand_clean) < 3:
        return set()
    result = set()
    # Single edit operations
    for i in range(len(brand_clean)):
        # Deletion
        result.add(brand_clean[:i] + brand_clean[i+1:])
        # Substitution
        for c in "abcdefghijklmnopqrstuvwxyz0123456789":
            if c != brand_clean[i]:
                result.add(brand_clean[:i] + c + brand_clean[i+1:])
    # Insertion
    for i in range(len(brand_clean) + 1):
        for c in "abcdefghijklmnopqrstuvwxyz":
            result.add(brand_clean[:i] + c + brand_clean[i:])
    # Transposition
    for i in range(len(brand_clean) - 1):
        if brand_clean[i] != brand_clean[i+1]:
            result.add(brand_clean[:i] + brand_clean[i+1] + brand_clean[i] + brand_clean[i+2:])
    return {f"{v}.com" for v in result if len(v) >= 3}


def gen_token_variants(brand: str) -> set[str]:
    """Generate token reordering and concatenation variants."""
    brand_clean = brand.lower().replace(" ", "-")
    tokens = brand_clean.split("-") if "-" in brand_clean else [brand_clean]
    result = set()
    # Original
    result.add(brand_clean.replace("-", "") + ".com")
    result.add(brand_clean + ".com")
    # Token permutations (for multi-word brands)
    if len(tokens) > 1:
        for i in range(len(tokens)):
            # Move first token to end
            rotated = tokens[i:] + tokens[:i]
            result.add("".join(rotated) + ".com")
            result.add("-".join(rotated) + ".com")
        # Concatenation with common separators
        for sep in ["", "-", "_", "."]:
            result.add(sep.join(tokens) + ".com")
    return result


def gen_context_variants(brand: str) -> set[str]:
    """Generate brand-plus-context variants."""
    brand_clean = "".join(c for c in brand.lower() if c.isalnum())
    contexts = ["login", "verify", "secure", "account", "support", "billing",
                "payment", "auth", "portal", "help", "service", "official"]
    result = set()
    for ctx in contexts:
        result.add(f"{brand_clean}-{ctx}.com")
        result.add(f"{ctx}-{brand_clean}.com")
        result.add(f"{brand_clean}{ctx}.com")
        result.add(f"{ctx}{brand_clean}.com")
    return result


def gen_tld_variants(brand: str) -> set[str]:
    """Generate TLD substitution variants with prioritized TLDs."""
    brand_clean = "".join(c for c in brand.lower() if c.isalnum())
    # Prioritized TLDs (most common for phishing)
    tlds = ["com", "net", "org", "info", "biz", "io", "co", "top", "xyz",
            "click", "site", "online", "icu", "tk", "ml", "ga", "cf", "gq",
            "ru", "cn", "br", "in", "de", "fr", "uk", "us", "eu", "app",
            "dev", "me", "cc", "ws", "pw", "club", "vip", "live", "shop"]
    return {f"{brand_clean}.{tld}" for tld in tlds}


def gen_subdomain_variants(brand: str) -> set[str]:
    """Generate subdomain impersonation variants."""
    brand_clean = "".join(c for c in brand.lower() if c.isalnum())
    parents = ["login-portal.xyz", "secure-auth.click", "verify-billing.top",
               "account-verify.icu", "secure-login.com", "verify-account.net"]
    return {f"{brand_clean}.{parent}" for parent in parents}


def gen_unicode_variants(brand: str) -> set[str]:
    """Generate Unicode/confusable variants."""
    brand_clean = brand.lower()
    homoglyphs = {"a": "а", "e": "е", "o": "о", "p": "р", "c": "с",
                  "x": "х", "y": "у", "i": "і", "l": "ⅼ", "s": "ѕ"}
    result = set()
    # Single substitution
    for i, ch in enumerate(brand_clean):
        if ch in homoglyphs:
            result.add(brand_clean[:i] + homoglyphs[ch] + brand_clean[i+1:] + ".com")
    # Full substitution
    full = "".join(homoglyphs.get(c, c) for c in brand_clean)
    if full != brand_clean:
        result.add(full + ".com")
    return result


def gen_combined(brand: str, max_candidates: int = GLOBAL_CANDIDATE_CAP) -> set[str]:
    """Combined best-supported experimental configuration (CG7)."""
    result = set()
    result.update(gen_edit_distance(brand))
    result.update(gen_token_variants(brand))
    result.update(gen_context_variants(brand))
    result.update(gen_tld_variants(brand))
    result.update(gen_subdomain_variants(brand))
    result.update(gen_unicode_variants(brand))
    # Also include base generator
    try:
        base = generate(brand, max_candidates=max_candidates)
        result.update(c.domain for c in base)
    except Exception:
        pass
    return result


# --- Configuration mapping ---

CONFIGS = {
    "CG0": lambda b: set(c.domain for c in generate(b, max_candidates=GLOBAL_CANDIDATE_CAP)),
    "CG1": lambda b: set(c.domain for c in generate(b, max_candidates=GLOBAL_CANDIDATE_CAP, rank_by_similarity=True)),
    "CG2": lambda b: gen_edit_distance(b),
    "CG3": lambda b: gen_context_variants(b),
    "CG4": lambda b: gen_unicode_variants(b),
    "CG5": lambda b: gen_tld_variants(b),
    "CG6": lambda b: gen_combined(b),  # adaptive = combined
    "CG7": lambda b: gen_combined(b),
}


def load_ground_truth() -> dict[str, set[str]]:
    """Load PhreshPhish dev phishing domains by brand."""
    import pyarrow.parquet as pq
    path = DATA_DIR / "die16b2-phreshphish-train-001.parquet"
    t = pq.read_table(path, columns=["url", "label", "target"])
    brand_domains: dict[str, set[str]] = {}
    for i in range(t.num_rows):
        if t.column("label")[i].as_py() != "phish":
            continue
        url = t.column("url")[i].as_py()
        domain = url.split("//")[-1].split("/")[0].split(":")[0] if "//" in url else url.split("/")[0]
        target = t.column("target")[i].as_py()
        if target:
            brand_domains.setdefault(target, set()).add(domain.lower())
    # Filter test domains
    test_domains = set()
    for shard in ["die16b2-phreshphish-test-001.parquet", "die16b2-phreshphish-test-002.parquet"]:
        tt = pq.read_table(DATA_DIR / shard, columns=["url"])
        for i in range(tt.num_rows):
            url = tt.column("url")[i].as_py()
            domain = url.split("//")[-1].split("/")[0].split(":")[0] if "//" in url else url.split("/")[0]
            test_domains.add(domain.lower())
    for brand in brand_domains:
        brand_domains[brand] = {d for d in brand_domains[brand] if d not in test_domains}
    return brand_domains


def run_ablation(brands: dict[str, set[str]], config_names: list[str]) -> dict:
    """Run ablation experiments for all configurations."""
    results = {}
    for cfg_name in config_names:
        gen_func = CONFIGS[cfg_name]
        total_known = 0
        total_hits = 0
        total_candidates = 0
        per_brand = {}
        t0 = time.time()
        for brand, known in brands.items():
            brand_clean = brand.lower().split()[0]
            brand_clean = "".join(c for c in brand_clean if c.isalnum() or c in "-.")
            if not brand_clean or len(brand_clean) < 2:
                continue
            try:
                cands = gen_func(brand_clean)
            except Exception as e:
                cands = set()
            cands = {c.lower().rstrip(".") for c in cands}
            hits = known & cands
            total_known += len(known)
            total_hits += len(hits)
            total_candidates += len(cands)
            per_brand[brand] = {
                "candidates": len(cands),
                "known": len(known),
                "hits": len(hits),
                "recall": round(len(hits) / len(known), 4) if known else 0,
            }
        elapsed = time.time() - t0
        results[cfg_name] = {
            "total_candidates": total_candidates,
            "total_known": total_known,
            "total_hits": total_hits,
            "overall_recall": round(total_hits / total_known, 4) if total_known else 0,
            "avg_candidates_per_brand": round(total_candidates / len(per_brand), 1) if per_brand else 0,
            "elapsed_seconds": round(elapsed, 2),
            "per_brand": per_brand,
        }
    return results


def main():
    brands = load_ground_truth()
    sorted_brands = dict(sorted(brands.items(), key=lambda x: -len(x[1]))[:30])
    print(f"Evaluating {len(sorted_brands)} brands, {sum(len(v) for v in sorted_brands.values())} known domains")

    config_names = ["CG0", "CG1", "CG2", "CG3", "CG4", "CG5", "CG6", "CG7"]
    results = run_ablation(sorted_brands, config_names)

    print(f"\n{'Config':<6} {'Pool':>8} {'Hits':>6} {'Recall':>8} {'AvgCands':>10} {'Time':>7}")
    for cfg in config_names:
        r = results[cfg]
        print(f"{cfg:<6} {r['total_candidates']:>8} {r['total_hits']:>6} {r['overall_recall']:>8.4f} "
              f"{r['avg_candidates_per_brand']:>10.1f} {r['elapsed_seconds']:>7.2f}")

    out = OUT_DIR / "peep02_cgo_ablation.json"
    with open(out, "w") as f:
        json.dump({"brands": len(sorted_brands), "configs": results}, f, indent=2)
    print(f"\nManifest written to {out}")


if __name__ == "__main__":
    main()
