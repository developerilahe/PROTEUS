"""Common Crawl historical URL index (optional, best-effort).

The index is a historical website-intelligence source. Querying by a domain
returns captured URLs for that domain and its subdomains, not unrelated brand
misspellings. During development the public index repeatedly returned HTTP
502/504, so this adapter is best-effort and never blocks the run.
"""
from __future__ import annotations

import json
from urllib.parse import urlencode

from ..filtering import normalize_host
from ..models import SourceResult, parse_timestamp, utc_now
from .base import (
    DiscoverySource,
    SourceContext,
    make_observation,
    record_id,
    result_from_error,
    status_for_http,
)

COLLINFO_URL = "https://index.commoncrawl.org/collinfo.json"
INDEX_HOST = "index.commoncrawl.org"


def _cc_timestamp(value: str) -> str | None:
    text = value.strip()
    if len(text) == 14 and text.isdigit():
        return (
            f"{text[0:4]}-{text[4:6]}-{text[6:8]}T"
            f"{text[8:10]}:{text[10:12]}:{text[12:14]}+00:00"
        )
    return text if parse_timestamp(text) is not None else None


class CommonCrawlSource(DiscoverySource):
    source_id = "commoncrawl"
    source_kind = "historical_web_index"
    description = "Common Crawl URL index (historical captures, exact domain)"
    terms_url = "https://commoncrawl.org/terms-of-use"
    rate_limit = "Public index; no published per-client quota; best-effort only"
    requires_domain = True
    discovery_capability = (
        "Historical URL captures for an exact domain and its subdomains. It is a "
        "presence/history signal, not a lookalike-domain discovery mechanism."
    )

    def discover(self, query, ctx: SourceContext) -> SourceResult:
        started = utc_now()
        if not query.official_domain:
            return SourceResult(
                self.source_id, status="skipped", started_at=started,
                completed_at=started, error="requires a legitimate domain, not a bare keyword",
            )
        try:
            listing = ctx.get(COLLINFO_URL, allowed_hosts=(INDEX_HOST,), retries=1)
            if listing.status != 200:
                return SourceResult(
                    self.source_id, status=status_for_http(listing.status), request_count=1,
                    started_at=started, completed_at=utc_now(),
                    error=f"index listing HTTP {listing.status}",
                )
            collections = json.loads(listing.body.decode("utf-8"))
            index_id = collections[0]["id"] if isinstance(collections, list) and collections else None
            if not isinstance(index_id, str) or not index_id:
                raise ValueError("no index id")
            url = f"https://{INDEX_HOST}/{index_id}-index?" + urlencode({
                "url": query.official_domain,
                "matchType": "domain",
                "output": "json",
                "fl": "url,timestamp",
                "limit": str(max(1, min(ctx.limit, 200))),
            })
            response = ctx.get(url, allowed_hosts=(INDEX_HOST,), retries=1)
        except Exception as exc:
            return result_from_error(self, exc, started_at=started, request_count=2)

        if response.status != 200:
            return SourceResult(
                self.source_id, status=status_for_http(response.status), request_count=2,
                started_at=started, completed_at=utc_now(),
                error=f"index query HTTP {response.status}",
            )

        raw_names = 0
        grouped: dict[str, dict[str, str]] = {}
        for line in response.body.decode("utf-8", errors="replace").splitlines():
            line = line.strip()
            if not line or line.startswith("{"):
                # Some index responses are JSONL; parse the fields we need.
                try:
                    record = json.loads(line)
                except ValueError:
                    continue
                captured_url = record.get("url") if isinstance(record, dict) else None
                timestamp = record.get("timestamp") if isinstance(record, dict) else None
            else:
                continue
            raw_names += 1
            domain = normalize_host(captured_url or "")
            if not domain:
                continue
            grouped.setdefault(domain, {})["observed_at"] = _cc_timestamp(str(timestamp or "")) or ""

        collected = utc_now()
        observations = tuple(
            make_observation(
                domain=domain,
                source_id=self.source_id,
                source_kind=self.source_kind,
                source_record_id=record_id("commoncrawl", domain, meta.get("observed_at", "")),
                collected_at=collected,
                observed_at=meta.get("observed_at") or None,
                metadata={"provider": "commoncrawl-url-index", "index": index_id},
            )
            for domain, meta in sorted(grouped.items())[: max(0, ctx.limit)]
        )
        return SourceResult(
            source_id=self.source_id,
            status="ok" if observations else "empty",
            raw_records=raw_names,
            raw_names=raw_names,
            unique_names=len(grouped),
            observations=observations,
            request_count=2,
            started_at=started,
            completed_at=collected,
            notes=("Historical exact-domain index; no unrelated-brand discovery expected.",),
        )
