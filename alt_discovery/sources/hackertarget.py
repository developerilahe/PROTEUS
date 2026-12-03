"""HackerTarget host-search passive DNS (exact domain only).

This source demonstrates a measured negative result for lookalike discovery:
passive DNS queried by an exact domain returns that domain's own hosts, not
unrelated brand misspellings. It remains useful for owned-infrastructure
inventory and for comparing mechanism coverage.
"""
from __future__ import annotations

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


class HackerTargetSource(DiscoverySource):
    source_id = "hackertarget"
    source_kind = "passive_dns"
    description = "HackerTarget host-search passive DNS (exact domain)"
    terms_url = "https://hackertarget.com/ip-tools"
    rate_limit = "Free tier: 50 API calls/day/IP, ~2 requests/second"
    requires_domain = True
    discovery_capability = (
        "Exact-domain passive DNS only. Cannot return unrelated brand misspellings; "
        "contributes owned-subdomain inventory and a measured zero-lookalike baseline."
    )

    def discover(self, query, ctx: SourceContext) -> SourceResult:
        started = utc_now()
        if not query.official_domain:
            return SourceResult(
                self.source_id, status="skipped", started_at=started,
                completed_at=started, error="requires a legitimate domain, not a bare keyword",
            )
        url = "https://api.hackertarget.com/hostsearch/?" + urlencode({"q": query.official_domain})
        try:
            response = ctx.get(url, allowed_hosts=("api.hackertarget.com",), retries=0)
        except Exception as exc:
            return result_from_error(self, exc, started_at=started)
        if response.status != 200:
            return SourceResult(
                self.source_id, status=status_for_http(response.status), request_count=1,
                started_at=started, completed_at=utc_now(), error=f"HTTP {response.status}",
            )
        text = response.body.decode("utf-8", errors="replace")
        lowered = text.lower()
        if "api count exceeded" in lowered or "error" in lowered[:80]:
            return SourceResult(
                self.source_id, status="rate_limited", request_count=1,
                started_at=started, completed_at=utc_now(),
                error="provider quota or input error",
            )

        raw_names = 0
        grouped: dict[str, dict[str, str]] = {}
        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue
            raw_names += 1
            parts = [part.strip() for part in line.split(",")]
            domain = normalize_host(parts[0])
            if not domain:
                continue
            grouped.setdefault(domain, {})["ip"] = parts[1] if len(parts) > 1 else ""

        collected = utc_now()
        observations = tuple(
            make_observation(
                domain=domain,
                source_id=self.source_id,
                source_kind=self.source_kind,
                source_record_id=record_id("hackertarget", domain),
                collected_at=collected,
                metadata={
                    "provider": "hackertarget-hostsearch",
                    "ip": meta.get("ip", ""),
                },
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
            request_count=1,
            started_at=started,
            completed_at=collected,
            notes=("Exact-domain passive DNS; no unrelated-brand discovery is expected.",),
        )
