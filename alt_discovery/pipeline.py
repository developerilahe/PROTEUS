"""Discovery orchestration: source execution, filtering, dedupe and comparison."""
from __future__ import annotations

import time
from pathlib import Path

from .baseline import compare, load_baseline, permutation_baseline
from .dedupe import merge_candidates, temporal_summary
from .filtering import candidate_match, derive_query
from .http import fetch
from .models import (
    MatchResult,
    RunResult,
    SourceStats,
    TOOL_VERSION,
    classify_registration,
    utc_now,
)
from .rdap_age import RegistrationResolver
from .sources import build_source, metadata as source_metadata
from .sources.base import RateLimiter, SourceContext, result_from_error

RATE_INTERVALS = {
    "crt.sh": 1.1,
    "subdomain.center": 12.0,
    "urlscan.io": 2.0,
    "certspotter": 1.0,
    "hackertarget": 1.0,
    "commoncrawl": 2.0,
    "openphish": 1.0,
}


def _better_match(current: MatchResult | None, candidate: MatchResult) -> MatchResult:
    if current is None:
        return candidate
    if candidate.rank != current.rank:
        return candidate if candidate.rank > current.rank else current
    return candidate if candidate.similarity > current.similarity else current


def run_discovery(
    value: str,
    *,
    source_names: tuple[str, ...],
    aliases: tuple[str, ...] = (),
    owned_domains: tuple[str, ...] = (),
    limit_per_source: int = 500,
    timeout: float = 45.0,
    similarity_threshold: float = 0.72,
    include_subdomain_brand: bool = True,
    collapse_registrable: bool = True,
    rdap_top: int = 5,
    baseline_mode: str = "permutation",
    baseline_path: str | Path | None = None,
    include_research_feeds: bool = False,
    fetcher=None,
    rate_limit: bool = True,
    now: str | None = None,
) -> RunResult:
    """Run the requested discovery mechanisms and merge their observations."""
    if limit_per_source < 0:
        raise ValueError("limit_per_source must be nonnegative")
    if timeout <= 0:
        raise ValueError("timeout must be positive")
    if rdap_top < 0:
        raise ValueError("rdap_top must be nonnegative")
    if not source_names:
        raise ValueError("at least one discovery source is required")

    started = utc_now()
    query = derive_query(value, aliases=aliases, owned_domains=owned_domains)
    stats: dict[str, SourceStats] = {
        name: SourceStats(source_id=name, status="pending") for name in source_names
    }
    observations = []
    matches: dict[str, MatchResult] = {}
    rate_limiters: dict[str, RateLimiter] = {}

    for name in source_names:
        source = build_source(name)
        limiter = rate_limiters.setdefault(
            name,
            RateLimiter(RATE_INTERVALS.get(name, 1.0) if rate_limit else 0.0),
        )
        ctx = SourceContext(
            timeout=timeout,
            limit=limit_per_source,
            fetcher=fetcher or fetch,
            rate_limiter=limiter,
            now=now or utc_now(),
        )
        try:
            result = source.discover(query, ctx)
        except Exception as exc:  # source adapters should classify, but never break the run
            result = result_from_error(source, exc, started_at=utc_now())

        source_stats = stats[name]
        source_stats.status = result.status
        source_stats.raw_records = result.raw_records
        source_stats.raw_names = result.raw_names
        source_stats.unique_names = result.unique_names
        source_stats.error = result.error
        source_stats.notes = result.notes
        kept_domains: set[str] = set()

        for observation in result.observations:
            match = candidate_match(
                observation.domain,
                query,
                similarity_threshold=similarity_threshold,
                include_subdomain_brand=include_subdomain_brand,
            )
            if "owned" in match.flags:
                source_stats.excluded_owned += 1
                continue
            if not match.matched:
                source_stats.excluded_no_match += 1
                continue
            if match.reserved_name:
                source_stats.excluded_reserved += 1
                continue
            source_stats.brand_matched += 1
            source_stats.kept += 1
            kept_domains.add(observation.domain)
            observations.append(observation)
            matches[observation.domain] = _better_match(matches.get(observation.domain), match)

        source_stats.matched_domains = len(kept_domains)

    records = merge_candidates(
        observations, matches, stats, now=now or utc_now(),
        collapse_registrable=collapse_registrable,
    )

    rdap_checked = 0
    if rdap_top > 0 and records:
        resolver = RegistrationResolver(timeout=min(8.0, timeout), now=now or utc_now())
        for index, record in enumerate(records[:rdap_top]):
            if index:
                time.sleep(1.0)  # polite, non-bulk RDAP pacing
            info = resolver.lookup(record.registrable)
            rdap_checked += 1
            record.registration["rdap"] = info.as_dict()
            if info.age_days is not None:
                record.registration = classify_registration(
                    info.age_days, source="AUTHORITATIVE RDAP",
                )
                record.registration["rdap"] = info.as_dict()
                record.registration["registration_date"] = info.registration_date
                record.registration["registrar"] = info.registrar
            elif info.error and info.error != "unknown":
                record.registration.setdefault("notes", []).append(
                    f"RDAP inconclusive: {info.error}"
                )

    if baseline_mode == "none":
        baseline_domains: set[str] = set()
        baseline_source = "none"
        approved = False
    elif baseline_mode == "file":
        if baseline_path is None:
            raise ValueError("baseline_path is required when baseline_mode='file'")
        baseline_domains = load_baseline(baseline_path)
        baseline_source = f"supplied file: {Path(baseline_path).name}"
        approved = True
    elif baseline_mode == "permutation":
        baseline_domains = permutation_baseline(query)
        baseline_source = "PROTEUS permutation generation (core.permutations.generate)"
        approved = False
    else:
        raise ValueError("baseline_mode must be permutation, file or none")

    baseline_result = compare(
        records,
        baseline_domains,
        baseline_source=baseline_source,
        approved=approved,
    )
    temporal = temporal_summary(records)

    shared_flagged = sum(1 for record in records if record.match.shared_hosting)
    subdomain_flagged = sum(1 for record in records if record.match.brand_in_subdomain)
    sibling_flagged = sum(1 for record in records if record.match.sibling_of_official)
    safeguards = {
        "owned_domains_excluded": list(query.owned_domains),
        "reserved_names_excluded": sum(item.excluded_reserved for item in stats.values()),
        "shared_infrastructure_flagged": shared_flagged,
        "brand_in_subdomain_flagged": subdomain_flagged,
        "sibling_of_official_flagged": sibling_flagged,
        "ownership_state": "UNKNOWN for every candidate; no ownership inventory was supplied",
        "shared_infrastructure_policy": (
            "Shared-host tenants are flagged, not promoted. A brand label on a shared "
            "platform needs page-content or ownership evidence before a malicious association."
        ),
        "sibling_tld_policy": (
            "A different TLD with the same label (for example example.net vs example.com) "
            "is not ownership evidence and is not treated as malicious."
        ),
        "no_candidate_contact": (
            "Discovered domains were not resolved, visited, screenshotted or fetched. "
            "Only provider endpoints were queried."
        ),
        "validation_policy": (
            "Discovery sources are excluded from validation. OpenPhish, urlscan.io and CT "
            "observations cannot be reused as independent validation for the same finding."
        ),
    }

    return RunResult(
        query=query,
        records=tuple(records),
        sources=tuple(stats[name] for name in source_names),
        baseline=baseline_result,
        temporal=temporal,
        safeguards=safeguards,
        generated_at=utc_now(),
        run_metadata={
            "tool_version": TOOL_VERSION,
            "started_at": started,
            "completed_at": utc_now(),
            "sources_requested": list(source_names),
            "limit_per_source": limit_per_source,
            "timeout_seconds": timeout,
            "similarity_threshold": similarity_threshold,
            "include_subdomain_brand": include_subdomain_brand,
            "collapse_registrable": collapse_registrable,
            "rdap_top_requested": rdap_top,
            "rdap_domains_checked": rdap_checked,
            "baseline_mode": baseline_mode,
            "include_research_feeds": include_research_feeds,
            "rate_limit_enabled": rate_limit,
            "source_metadata": source_metadata(),
        },
    )
