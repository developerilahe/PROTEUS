"""DIE-01 controlled offline experiments (no network, no database, no live DNS).

Generates sanitized machine-readable evidence about candidate volume, overlap,
normalization behavior and score-tier sensitivity to evidence availability.
"""
from __future__ import annotations

import csv
import json
import time
from collections import Counter
from pathlib import Path

import sys

REPO = Path(r"C:\Users\hm\AppData\Local\Temp\opencode\security-restore-main")
OUT = Path(r"C:\Users\hm\AppData\Local\Temp\opencode\die01\artifacts")
sys.path.insert(0, str(REPO))

from core.models import DnsFacts  # noqa: E402
from core.normalize import (  # noqa: E402
    from_ascii_label, is_valid_domain, normalize, registrable_domain,
    to_ascii_label, to_ascii,
)
from core.permutations import generate  # noqa: E402
from core.scoring import analyze_candidate  # noqa: E402


def budget_experiment(brand: str) -> dict:
    t0 = time.perf_counter()
    all_candidates = generate(brand, max_candidates=2000)
    elapsed_ms = round((time.perf_counter() - t0) * 1000, 2)
    techniques = Counter(c.technique for c in all_candidates)
    domains = [c.domain for c in all_candidates]
    ranked = generate(brand, max_candidates=2000, rank_by_similarity=True)
    ranked_domains = [c.domain for c in ranked]
    budgets = {}
    for k in (25, 50, 100, 250, 500, 1000, 2000):
        subset = set(ranked_domains[:k])
        budgets[str(k)] = {
            "unique_domains": len(subset),
            "technique_count": len({c.technique for c in ranked[:k]}),
            "overlap_with_discovery_order_top_k": len(
                subset & set(domains[:k])
            ),
        }
    return {
        "brand": brand,
        "generation_time_ms": elapsed_ms,
        "generated_unique": len(all_candidates),
        "technique_counts": dict(sorted(techniques.items())),
        "budget_behavior": budgets,
        "discovery_order_top_10": domains[:10],
        "similarity_rank_top_10": ranked_domains[:10],
    }


NORMALIZATION_CASES = [
    ("uppercase", "EXAMPLE.COM"),
    ("trailing_dot", "example.com."),
    ("unicode_nfc", "exämple.com"),
    ("unicode_nfd", "e\u0301xample.com"),
    ("punycode_input", "xn--exmple-cua.com"),
    ("mixed_script", "examp\u043b e.com".replace(" ", "")),
    ("multi_label_suffix", "shop.example.co.uk"),
    ("private_suffix", "app.example.github.io"),
    ("fqdn_host", "login.example.com"),
    ("wildcard", "*.example.com"),
    ("url_with_path", "https://example.com/login?next=/admin"),
    ("invalid_hyphen", "-bad.example.com"),
    ("empty", ""),
]


def normalization_experiment() -> list[dict]:
    rows = []
    for name, value in NORMALIZATION_CASES:
        rows.append({
            "case": name,
            "input": value,
            "normalize": normalize(value),
            "to_ascii": to_ascii(value),
            "registrable_domain": registrable_domain(value),
            "is_valid_domain": is_valid_domain(value),
        })
    rows.append({
        "case": "ascii_label_roundtrip",
        "input": "b\u00fccher",
        "normalize": normalize("b\u00fccher"),
        "to_ascii": to_ascii_label("b\u00fccher"),
        "from_ascii_label": from_ascii_label(
            to_ascii_label("b\u00fccher")
        ),
        "is_valid_domain": is_valid_domain("b\u00fccher.example"),
    })
    return rows


def scoring_experiment(brand: str) -> dict:
    candidates = generate(brand, max_candidates=25, rank_by_similarity=True)
    facts_variants = {
        "none": None,
        "nxdomain": DnsFacts(dns_status="nxdomain", source="fixture"),
        "timeout": DnsFacts(dns_status="timeout", source="fixture"),
        "resolved_no_mail": DnsFacts(
            dns_status="resolved", a_records=("203.0.113.10",),
            source="fixture",
        ),
        "resolved_with_mail_and_new": DnsFacts(
            dns_status="resolved", a_records=("203.0.113.10",),
            mx_records=("mx.example.test",), created_days_ago=3,
            registrar="ExampleRegistrar", source="fixture",
        ),
    }
    results = {}
    for label, facts in facts_variants.items():
        tiers = Counter()
        signals = Counter()
        findings = 0
        for candidate in candidates:
            finding = analyze_candidate(brand, candidate, facts)
            if finding is None:
                continue
            findings += 1
            tiers[finding.tier] += 1
            for signal in finding.signals:
                signals[signal.key] += 1
        results[label] = {
            "findings": findings,
            "tiers": dict(tiers),
            "signal_key_counts": dict(signals.most_common(12)),
        }
    return {"brand": brand, "candidate_count": len(candidates), "variants": results}


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    brand = "acme-finance.example"
    metrics = {
        "scope": "DIE-01 controlled offline experiments; synthetic names only",
        "network_calls": 0,
        "database_calls": 0,
        "budget_experiment": budget_experiment(brand),
        "normalization": normalization_experiment(),
        "scoring_sensitivity": scoring_experiment(brand),
    }
    (OUT / "die01_offline_metrics.json").write_text(
        json.dumps(metrics, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    with (OUT / "die01_normalization_cases.csv").open(
        "w", newline="", encoding="utf-8"
    ) as handle:
        fieldnames = sorted(
            {key for row in metrics["normalization"] for key in row.keys()}
        )
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(metrics["normalization"])
    print(f"generated={metrics['budget_experiment']['generated_unique']}")
    print(f"techniques={len(metrics['budget_experiment']['technique_counts'])}")
    print(f"wrote={OUT / 'die01_offline_metrics.json'}")


if __name__ == "__main__":
    main()
