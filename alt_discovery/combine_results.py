"""Combine previously written per-brand JSON results without new queries.

This makes the multi-brand summary reproducible even when providers are rate
limited at different times: run each brand independently, then combine the
saved JSON files.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from .models import TOOL_VERSION, utc_now
from .sources import metadata


def _summary_from_payload(payload: dict) -> dict:
    query = payload.get("query", {})
    totals = payload.get("totals", {})
    temporal = payload.get("temporal", {})
    baseline = payload.get("baseline_comparison", {})
    return {
        "input": query.get("official_domain") or query.get("input"),
        "official_domain": query.get("official_domain"),
        "brand_label": query.get("brand_label"),
        "candidates": totals.get("candidates", 0),
        "observed_hosts": totals.get("observed_hosts", 0),
        "registrable_domains": totals.get("registrable_domains", 0),
        "multi_source_candidates": totals.get("multi_source_candidates", 0),
        "temporal": temporal,
        "baseline": {
            "baseline_count": baseline.get("baseline_count", 0),
            "alternative_only_count": baseline.get("alternative_only_count", 0),
            "overlap_count": baseline.get("overlap_count", 0),
            "alternative_only_by_source": baseline.get("alternative_only_by_source", {}),
        },
        "sources": payload.get("sources", []),
        "generated_at": payload.get("generated_at"),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out-dir", default="results/task3")
    parser.add_argument("--brands", default="paypal.com,microsoft.com,pashabank.az",
                        help="comma-separated result file stems")
    args = parser.parse_args(argv)

    out_dir = Path(args.out_dir)
    rows = []
    missing = []
    for brand in [item.strip() for item in args.brands.split(",") if item.strip()]:
        path = out_dir / f"{brand}.json"
        if not path.exists():
            missing.append(brand)
            continue
        rows.append(_summary_from_payload(json.loads(path.read_text(encoding="utf-8"))))

    summary = {
        "task": "Task 3 - Alternative Domain Discovery and Intelligence Correlation",
        "tool_version": TOOL_VERSION,
        "generated_at": utc_now(),
        "source_metadata": metadata(),
        "brands": rows,
        "missing": missing,
        "note": "Combined from saved per-brand JSON; provider query times may differ.",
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
    for item in rows:
        lines.append(
            f"| {item['input']} | {item['candidates']} | {item['observed_hosts']} | "
            f"{item['registrable_domains']} | {item['multi_source_candidates']} | "
            f"{item['temporal'].get('newly_observed_certificate_count', 0)} | "
            f"{item['temporal'].get('newly_registered_domain_count', 0)} | "
            f"{item['baseline']['alternative_only_count']} |"
        )
    if missing:
        lines += ["", "## Missing results", ""] + [f"- {item}" for item in missing]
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
