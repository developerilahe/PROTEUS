"""Command-line entry point: ``python -m alt_discovery <brand-or-domain>``."""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

from .models import TOOL_NAME, TOOL_VERSION
from .pipeline import run_discovery
from .report import write_outputs
from .sources import ALL_IMPLEMENTED, metadata, parse_source_names


def _slug(value: str) -> str:
    text = re.sub(r"[^a-z0-9.-]+", "-", value.casefold()).strip("-.")
    return text[:80] or "brand"


def _read_allowlist(path: str | None) -> tuple[str, ...]:
    if not path:
        return ()
    values = []
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        values.append(line)
    return tuple(values)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m alt_discovery",
        description=(
            "PROTEUS Task 3 alternative domain discovery PoC. Queries fixed, "
            "allowlisted public providers; never resolves or visits a discovered domain."
        ),
    )
    parser.add_argument("brand", nargs="?", help="brand keyword or legitimate domain (e.g. paypal.com or pashabank)")
    parser.add_argument("--sources", default="default",
                        help=f"comma-separated sources or 'default'/'all'; available: {', '.join(ALL_IMPLEMENTED)}")
    parser.add_argument("--include-research-feeds", action="store_true",
                        help="explicitly enable OpenPhish (non-commercial research terms only)")
    parser.add_argument("--alias", action="append", default=[],
                        help="additional brand token/alias; repeatable")
    parser.add_argument("--owned-domain", action="append", default=[],
                        help="authorized/owned domain to exclude; repeatable")
    parser.add_argument("--allowlist", help="file of owned/authorized domains, one per line")
    parser.add_argument("--limit-per-source", type=int, default=500)
    parser.add_argument("--timeout", type=float, default=45.0)
    parser.add_argument("--similarity-threshold", type=float, default=0.72)
    parser.add_argument("--exclude-subdomain-brand", action="store_true",
                        help="drop candidates where the brand appears only in a subdomain")
    parser.add_argument("--no-collapse-registrable", action="store_true",
                        help="keep one row per observed hostname instead of one row per registrable domain")
    parser.add_argument("--rdap-top", type=int, default=5,
                        help="RDAP registration-age checks for the top N candidates (0 disables)")
    parser.add_argument("--no-rdap", action="store_true", help="disable RDAP enrichment")
    parser.add_argument("--baseline", choices=("permutation", "file", "none"), default="permutation")
    parser.add_argument("--baseline-file", help="approved baseline JSON (domains/records/candidates)")
    parser.add_argument("--json-out", help="write full JSON result")
    parser.add_argument("--csv-out", help="write candidate CSV")
    parser.add_argument("--summary-out", help="write Markdown summary")
    parser.add_argument("--no-rate-limit", action="store_true",
                        help="disable polite pacing (tests only; not recommended for live use)")
    parser.add_argument("--print-source-metadata", action="store_true",
                        help="print source terms/rate limits and exit")
    parser.add_argument("--quiet", action="store_true")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.print_source_metadata:
        import json

        print(json.dumps(metadata(), ensure_ascii=False, indent=2, sort_keys=True))
        return 0
    if not args.brand:
        parser.error("a brand keyword or legitimate domain is required")
        return 2

    try:
        names = parse_source_names(args.sources, include_research_feeds=args.include_research_feeds)
    except ValueError as exc:
        parser.error(str(exc))
        return 2
    if "openphish" in names and not args.include_research_feeds:
        parser.error("OpenPhish is research-only; pass --include-research-feeds to opt in")
        return 2

    owned = list(args.owned_domain) + list(_read_allowlist(args.allowlist))
    try:
        result = run_discovery(
            args.brand,
            source_names=names,
            aliases=tuple(args.alias),
            owned_domains=tuple(owned),
            limit_per_source=args.limit_per_source,
            timeout=args.timeout,
            similarity_threshold=args.similarity_threshold,
            include_subdomain_brand=not args.exclude_subdomain_brand,
            collapse_registrable=not args.no_collapse_registrable,
            rdap_top=0 if args.no_rdap else args.rdap_top,
            baseline_mode=args.baseline,
            baseline_path=args.baseline_file,
            include_research_feeds=args.include_research_feeds,
            rate_limit=not args.no_rate_limit,
        )
    except (ValueError, FileNotFoundError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    slug = _slug(result.query.official_domain or result.query.brand_label)
    base = Path("results") / "task3"
    json_out = args.json_out or str(base / f"{slug}.json")
    csv_out = args.csv_out or str(base / f"{slug}.csv")
    summary_out = args.summary_out or str(base / f"{slug}.md")
    written = write_outputs(
        result, json_path=json_out, csv_path=csv_out, summary_path=summary_out,
    )

    if not args.quiet:
        print(f"{TOOL_NAME} v{TOOL_VERSION}")
        print(f"Query: {args.brand} -> candidates={len(result.records)}")
        print("Source coverage:")
        for item in result.sources:
            print(
                f"  {item.source_id:18} status={item.status:12} raw={item.raw_records:5} "
                f"unique={item.unique_names:5} matched={item.brand_matched:5} "
                f"kept={item.kept:5} merged={item.merged_candidates:5} "
                f"exclusive={item.exclusive_candidates:5}"
            )
        print(
            f"Temporal: new_cert={result.temporal['newly_observed_certificate_count']} "
            f"new_registration={result.temporal['newly_registered_domain_count']} "
            f"baseline_overlap={result.baseline['overlap_count']} "
            f"alt_only={result.baseline['alternative_only_count']}"
        )
        print("Top candidates (discovery only; not validated):")
        for record in result.records[:10]:
            print(
                f"  {record.domain:55} {record.match.strength:8} "
                f"{','.join(record.sources):30} {'|'.join(record.match.flags) or '-'}"
            )
        for kind, path in written.items():
            print(f"Wrote {kind}: {path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
