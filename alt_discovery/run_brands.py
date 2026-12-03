"""Run the Task 3 PoC across an agreed set of research brands.

Example:
    python -m alt_discovery.run_brands --brands paypal.com,microsoft.com,pashabank.az

Each brand gets JSON/CSV/Markdown output; a combined summary is written to
``combined_summary.json`` and ``combined_summary.md``.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

from .models import TOOL_VERSION, utc_now
from .pipeline import run_discovery
from .report import write_outputs
from .sources import metadata, parse_source_names


def _slug(value: str) -> str:
    return "".join(ch if ch.isalnum() or ch in ".-" else "-" for ch in value.casefold()).strip("-.")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--brands", default="paypal.com,microsoft.com,pashabank.az",
                        help="comma-separated brand keywords or legitimate domains")
    parser.add_argument("--sources", default="default")
    parser.add_argument("--include-research-feeds", action="store_true")
    parser.add_argument("--out-dir", default="results/task3")
    parser.add_argument("--limit-per-source", type=int, default=5000)
    parser.add_argument("--timeout", type=float, default=60.0)
    parser.add_argument("--rdap-top", type=int, default=5)
    parser.add_argument("--sleep-between-brands", type=float, default=0.0,
                        help="seconds to wait between brands (use 65 for Subdomain Center's 5/min limit)")
    parser.add_argument("--no-rate-limit", action="store_true")
    args = parser.parse_args(argv)

    try:
        source_names = parse_source_names(args.sources, include_research_feeds=args.include_research_feeds)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if "openphish" in source_names and not args.include_research_feeds:
        print("error: OpenPhish requires --include-research-feeds", file=sys.stderr)
        return 2

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    brands = [item.strip() for item in args.brands.split(",") if item.strip()]
    combined: list[dict] = []
    failures: list[dict] = []

    for position, brand in enumerate(brands):
        if position and args.sleep_between_brands > 0:
            time.sleep(args.sleep_between_brands)
        print(f"Running {brand} ...", flush=True)
        try:
            result = run_discovery(
                brand,
                source_names=source_names,
                limit_per_source=args.limit_per_source,
                timeout=args.timeout,
                rdap_top=args.rdap_top,
                baseline_mode="permutation",
                include_research_feeds=args.include_research_feeds,
                rate_limit=not args.no_rate_limit,
            )
        except Exception as exc:
            failures.append({"brand": brand, "error": type(exc).__name__})
            print(f"  failed: {type(exc).__name__}", file=sys.stderr)
            continue

        slug = _slug(result.query.official_domain or result.query.brand_label)
        paths = write_outputs(
            result,
            json_path=out_dir / f"{slug}.json",
            csv_path=out_dir / f"{slug}.csv",
            summary_path=out_dir / f"{slug}.md",
        )
        payload = result.as_dict()
        combined.append({
            "input": brand,
            "official_domain": result.query.official_domain,
            "brand_label": result.query.brand_label,
            "candidates": len(result.records),
            "observed_hosts": payload["totals"]["observed_hosts"],
            "registrable_domains": payload["totals"]["registrable_domains"],
            "multi_source_candidates": payload["totals"]["multi_source_candidates"],
            "temporal": result.temporal,
            "baseline": {
                "baseline_count": result.baseline["baseline_count"],
                "alternative_only_count": result.baseline["alternative_only_count"],
                "overlap_count": result.baseline["overlap_count"],
                "alternative_only_by_source": result.baseline["alternative_only_by_source"],
            },
            "sources": [
                {
                    "source_id": item.source_id,
                    "status": item.status,
                    "raw_records": item.raw_records,
                    "unique_names": item.unique_names,
                    "brand_matched": item.brand_matched,
                    "kept": item.kept,
                    "merged_candidates": item.merged_candidates,
                    "exclusive_candidates": item.exclusive_candidates,
                    "error": item.error,
                }
                for item in result.sources
            ],
            "paths": paths,
        })
        print(
            f"  candidates={len(result.records)} hosts={payload['totals']['observed_hosts']} "
            f"registrables={payload['totals']['registrable_domains']}"
        )

    summary = {
        "task": "Task 3 - Alternative Domain Discovery and Intelligence Correlation",
        "tool_version": TOOL_VERSION,
        "generated_at": utc_now(),
        "source_metadata": metadata(),
        "brands": combined,
        "failures": failures,
    }
    (out_dir / "combined_summary.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=2, sort_keys=True), encoding="utf-8",
    )

    lines = [
        "# Task 3 combined discovery summary",
        "",
        f"Generated: {summary['generated_at']}",
        "",
        "| Brand | Candidates | Observed hosts | Registrables | Multi-source | New cert | New registration | Alt-only vs permutation |",
        "|---|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for item in combined:
        lines.append(
            f"| {item['input']} | {item['candidates']} | {item['observed_hosts']} | "
            f"{item['registrable_domains']} | {item['multi_source_candidates']} | "
            f"{item['temporal']['newly_observed_certificate_count']} | "
            f"{item['temporal']['newly_registered_domain_count']} | "
            f"{item['baseline']['alternative_only_count']} |"
        )
    if failures:
        lines += ["", "## Failures", ""]
        lines += [f"- {item['brand']}: {item['error']}" for item in failures]
    lines += [
        "",
        "All candidates are discovery-only and unvalidated. See per-brand Markdown/JSON/CSV files.",
        "",
    ]
    (out_dir / "combined_summary.md").write_text("\n".join(lines), encoding="utf-8")
    print(f"Wrote {out_dir / 'combined_summary.json'}")
    print(f"Wrote {out_dir / 'combined_summary.md'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
