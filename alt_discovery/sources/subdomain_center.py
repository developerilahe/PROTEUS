"""Subdomain Center ``octopus`` brand-cluster discovery.

The octopus engine returns domains sharing the queried registrable brand name.
Anonymous access returns a shuffled sample of at most 500 names, which is enough
for a reproducible PoC but is not a complete census.
"""
from __future__ import annotations

import json
from urllib.parse import urlencode

from ..filtering import normalize_host
from ..models import SourceResult, utc_now
from .base import (
    DiscoverySource,
    SourceContext,
    make_observation,
    record_id,
    result_from_error,
    status_for_http,
)


class SubdomainCenterSource(DiscoverySource):
    source_id = "subdomain.center"
    source_kind = "brand_cluster"
    description = "Subdomain Center octopus brand-cluster search"
    terms_url = "https://subdomain.center/"
    rate_limit = "Anonymous: 5 requests/minute/IP and up to 500 shuffled results per query"
    requires_domain = True
    discovery_capability = (
        "Brand-cluster discovery across a large web-scale hostname index; anonymous "
        "results are a shuffled sample, not a complete or sorted census."
    )

    def discover(self, query, ctx: SourceContext) -> SourceResult:
        started = utc_now()
        if not query.official_domain:
            return SourceResult(
                self.source_id, status="skipped", started_at=started,
                completed_at=started, error="requires a legitimate domain, not a bare keyword",
            )
        url = "https://api.subdomain.center/?" + urlencode({
            "domain": query.official_domain,
            "engine": "octopus",
            "match": "prefix",
        })
        try:
            response = ctx.get(url, allowed_hosts=("api.subdomain.center",), retries=1)
        except Exception as exc:
            return result_from_error(self, exc, started_at=started)
        if response.status != 200:
            return SourceResult(
                self.source_id, status=status_for_http(response.status), request_count=1,
                started_at=started, completed_at=utc_now(), error=f"HTTP {response.status}",
            )
        try:
            records = json.loads(response.body.decode("utf-8"))
        except (UnicodeError, ValueError) as exc:
            return SourceResult(
                self.source_id, status="error", request_count=1, started_at=started,
                completed_at=utc_now(), error=f"invalid JSON: {type(exc).__name__}",
            )
        if not isinstance(records, list):
            return SourceResult(
                self.source_id, status="error", request_count=1, started_at=started,
                completed_at=utc_now(), error="provider did not return a JSON array",
            )

        raw_names = 0
        unique: dict[str, None] = {}
        for item in records:
            if not isinstance(item, str):
                continue
            raw_names += 1
            domain = normalize_host(item)
            if domain:
                unique.setdefault(domain, None)

        collected = utc_now()
        observations = tuple(
            make_observation(
                domain=domain,
                source_id=self.source_id,
                source_kind=self.source_kind,
                source_record_id=record_id("subdomain.center", domain),
                collected_at=collected,
                metadata={
                    "provider": "subdomain.center",
                    "engine": response.headers.get("x-engine", "octopus"),
                    "tier": response.headers.get("x-tier", "anonymous"),
                    "result_cap": str(len(records)),
                    "truncated": response.headers.get("x-truncated", "unknown"),
                },
            )
            for domain in sorted(unique)[: max(0, ctx.limit)]
        )
        return SourceResult(
            source_id=self.source_id,
            status="ok" if observations else "empty",
            raw_records=len(records),
            raw_names=raw_names,
            unique_names=len(unique),
            observations=observations,
            request_count=1,
            started_at=started,
            completed_at=collected,
            notes=(
                "Anonymous result set is shuffled and capped at 500; no timestamps are supplied. "
                "No explicit public data license was found on the provider page.",
            ),
        )
