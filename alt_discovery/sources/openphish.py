"""OpenPhish community feed as a research-only discovery source.

Terms restrict the community feed to personal/academic/independent research and
prohibit commercial, product, detection, enrichment or automation use without
written consent. This source is therefore opt-in and must not be enabled in a
commercial deployment without permission.

Acceptance rule: a feed used for discovery cannot later be used as independent
validation for the same finding. The pipeline marks every OpenPhish observation
as discovery-only and never adds it to a validation source set.
"""
from __future__ import annotations

from ..filtering import normalize_host, url_host
from ..models import SourceResult, utc_now
from .base import (
    DiscoverySource,
    SourceContext,
    make_observation,
    record_id,
    result_from_error,
    status_for_http,
)

FEED_URL = "https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt"
FEED_HOST = "raw.githubusercontent.com"


class OpenPhishSource(DiscoverySource):
    source_id = "openphish"
    source_kind = "phishing_feed"
    description = "OpenPhish community phishing feed (research-only)"
    terms_url = "https://openphish.com/terms.html"
    rate_limit = "Community feed updated every 12 hours; no formal API quota"
    requires_domain = False
    discovery_capability = (
        "Returns currently reported phishing URLs. Brand filtering can discover active "
        "brand abuse that CT or web-scan sources have not indexed, but feed coverage is "
        "limited to reported URLs and is not a validation source."
    )

    def discover(self, query, ctx: SourceContext) -> SourceResult:
        started = utc_now()
        try:
            response = ctx.get(FEED_URL, allowed_hosts=(FEED_HOST,), retries=0)
        except Exception as exc:
            return result_from_error(self, exc, started_at=started)
        if response.status != 200:
            return SourceResult(
                self.source_id, status=status_for_http(response.status), request_count=1,
                started_at=started, completed_at=utc_now(), error=f"HTTP {response.status}",
            )

        raw_names = 0
        grouped: dict[str, set[str]] = {}
        for line in response.body.decode("utf-8", errors="replace").splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            raw_names += 1
            host = normalize_host(url_host(line))
            if not host:
                continue
            grouped.setdefault(host, set()).add(record_id("openphish", line)[:24])

        collected = utc_now()
        observations = tuple(
            make_observation(
                domain=domain,
                source_id=self.source_id,
                source_kind=self.source_kind,
                source_record_id=record_id("openphish", domain, *sorted(ids)[:2]),
                collected_at=collected,
                metadata={
                    "provider": "openphish-community-feed",
                    "discovery_only": "true",
                    "validation_eligible": "false",
                    "feed_url_count": str(len(ids)),
                },
            )
            for domain, ids in sorted(grouped.items())[: max(0, ctx.limit)]
        )
        return SourceResult(
            source_id=self.source_id,
            status="ok" if observations else "empty",
            raw_records=raw_names,
            raw_names=raw_names,
            unique_names=len(grouped),
            observations=observations,
            request_count=1,
            started_at=started,
            completed_at=collected,
            notes=(
                "Research-only feed. Discovery provenance must not be reused as independent validation.",
            ),
        )
