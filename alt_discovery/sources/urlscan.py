"""urlscan.io historical web-scan search.

The search API returns historical scan metadata, including the page domain,
domain age, TLS age, ASN and IP. It is a historical website-intelligence source,
not a live scanner: this PoC never submits a scan and never visits a result.
Unauthenticated search is limited to recent history and a small quota.
"""
from __future__ import annotations

import json
from urllib.parse import urlencode, urlsplit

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


def _bounded_text(value, limit: int = 120) -> str:
    if not isinstance(value, str):
        return ""
    return "".join(ch for ch in value if ch.isprintable())[:limit]


def _age(value) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int) and 0 <= value <= 100_000:
        return value
    return None


def _safe_url(value, limit: int = 300) -> str:
    """Keep host/path only; drop query and fragment (possible tokens/PII)."""
    if not isinstance(value, str):
        return ""
    try:
        parts = urlsplit(value)
    except ValueError:
        return ""
    if not parts.hostname:
        return _bounded_text(value, limit)
    host = parts.hostname.lower().rstrip(".")
    path = parts.path or "/"
    return _bounded_text(f"https://{host}{path}", limit)


class UrlscanSource(DiscoverySource):
    source_id = "urlscan.io"
    source_kind = "historical_web_scan"
    description = "urlscan.io historical scan search by page URL token"
    terms_url = "https://urlscan.io/docs/api/"
    rate_limit = (
        "Unauthenticated search observed at 30 requests/minute/IP; "
        "recent-history limit (search_date_limit_days) applies; API key recommended"
    )
    requires_domain = False
    discovery_capability = (
        "Discovers hostnames that appeared in submitted web scans, including phishing "
        "landing pages, with scan time, domain age and TLS age metadata. Coverage is "
        "limited to pages someone submitted to urlscan.io."
    )

    def discover(self, query, ctx: SourceContext) -> SourceResult:
        started = utc_now()
        token = query.brand_label
        size = max(1, min(100, ctx.limit))
        url = "https://urlscan.io/api/v1/search/?" + urlencode({
            "q": f"page.url:{token}",
            "size": size,
        })
        try:
            response = ctx.get(url, allowed_hosts=("urlscan.io",), retries=0)
        except Exception as exc:
            return result_from_error(self, exc, started_at=started)
        if response.status != 200:
            return SourceResult(
                self.source_id, status=status_for_http(response.status), request_count=1,
                started_at=started, completed_at=utc_now(), error=f"HTTP {response.status}",
            )
        try:
            payload = json.loads(response.body.decode("utf-8"))
        except (UnicodeError, ValueError) as exc:
            return SourceResult(
                self.source_id, status="error", request_count=1, started_at=started,
                completed_at=utc_now(), error=f"invalid JSON: {type(exc).__name__}",
            )
        if not isinstance(payload, dict) or not isinstance(payload.get("results"), list):
            return SourceResult(
                self.source_id, status="error", request_count=1, started_at=started,
                completed_at=utc_now(), error="provider did not return a results array",
            )

        grouped: dict[str, dict] = {}
        raw_names = 0
        for result in payload["results"]:
            if not isinstance(result, dict):
                continue
            page = result.get("page") if isinstance(result.get("page"), dict) else {}
            task = result.get("task") if isinstance(result.get("task"), dict) else {}
            raw_names += 1
            domain = normalize_host(
                page.get("domain") or task.get("domain") or task.get("url") or ""
            )
            if not domain:
                continue
            observed_at = task.get("time") if isinstance(task.get("time"), str) else None
            entry = grouped.get(domain)
            if entry is None:
                entry = {
                    "observed_at": observed_at,
                    "task_url": _safe_url(task.get("url")),
                    "uuids": set(),
                    "registration_age_days": _age(page.get("domainAgeDays")),
                    "cert_not_before": page.get("tlsValidFrom") if isinstance(page.get("tlsValidFrom"), str) else None,
                    "cert_age_days": _age(page.get("tlsAgeDays")),
                    "metadata": {},
                }
                grouped[domain] = entry
            else:
                old = parse_timestamp(entry["observed_at"])
                new = parse_timestamp(observed_at)
                if new is not None and (old is None or new > old):
                    entry["observed_at"] = observed_at
                    entry["task_url"] = _safe_url(task.get("url")) or entry["task_url"]
                    if _age(page.get("domainAgeDays")) is not None:
                        entry["registration_age_days"] = _age(page.get("domainAgeDays"))
                    if isinstance(page.get("tlsValidFrom"), str):
                        entry["cert_not_before"] = page.get("tlsValidFrom")
                    if _age(page.get("tlsAgeDays")) is not None:
                        entry["cert_age_days"] = _age(page.get("tlsAgeDays"))
            uuid = task.get("uuid") if isinstance(task.get("uuid"), str) else ""
            if uuid:
                entry["uuids"].add(uuid[:80])
            entry["metadata"].update({
                "asn": _bounded_text(page.get("asn"), 32),
                "asn_name": _bounded_text(page.get("asnname"), 120),
                "ip": _bounded_text(page.get("ip"), 64),
                "country": _bounded_text(page.get("country"), 8),
                "server": _bounded_text(page.get("server"), 60),
                "scan_source": _bounded_text(task.get("source"), 80),
                "title": _bounded_text(page.get("title"), 120),
            })

        collected = utc_now()
        observations = []
        for domain in sorted(grouped)[: max(0, ctx.limit)]:
            entry = grouped[domain]
            uuids = tuple(sorted(entry["uuids"])[:3])
            observations.append(make_observation(
                domain=domain,
                source_id=self.source_id,
                source_kind=self.source_kind,
                source_record_id=record_id("urlscan.io", domain, *uuids),
                collected_at=collected,
                observed_at=entry["observed_at"],
                cert_not_before=entry["cert_not_before"],
                registration_age_days=entry["registration_age_days"],
                registration_source="urlscan.io page.domainAgeDays (provider-derived)",
                observed_url=entry["task_url"] or None,
                metadata={
                    **entry["metadata"],
                    "scan_uuids": ",".join(uuids),
                    "tls_age_days": str(entry["cert_age_days"] or ""),
                },
            ))

        return SourceResult(
            source_id=self.source_id,
            status="ok" if observations else "empty",
            raw_records=len(payload["results"]),
            raw_names=raw_names,
            unique_names=len(grouped),
            observations=tuple(observations),
            request_count=1,
            started_at=started,
            completed_at=collected,
            notes=(
                f"Provider total={payload.get('total', 'unknown')}; "
                f"search_date_limit_days={payload.get('search_date_limit_days', 'unknown')}. "
                "Registration age is provider-derived, not authoritative RDAP.",
            ),
        )
