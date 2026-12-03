"""Cert Spotter (SSLMate) exact-domain CT enrichment.

Exact-domain queries cannot discover arbitrary misspellings. They are included
to measure a second CT index and to inventory an official domain's subdomains;
most resulting names are owned infrastructure and are excluded by the filter.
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


class CertSpotterSource(DiscoverySource):
    source_id = "certspotter"
    source_kind = "certificate_transparency"
    description = "SSLMate Cert Spotter exact-domain CT search (subdomains only)"
    terms_url = "https://sslmate.com/ct_search_api/"
    rate_limit = "Anonymous evaluation: 10 full-domain queries/hour; 100 single-host/hour"
    requires_domain = True
    discovery_capability = (
        "Mostly owned-infrastructure inventory: the API searches one registered domain "
        "and its subdomains, though certificate SANs can occasionally expose unrelated "
        "names. Useful for certificate freshness and shared-certificate checks."
    )

    def discover(self, query, ctx: SourceContext) -> SourceResult:
        started = utc_now()
        if not query.official_domain:
            return SourceResult(
                self.source_id, status="skipped", started_at=started,
                completed_at=started, error="requires a legitimate domain, not a bare keyword",
            )
        url = "https://api.certspotter.com/v1/issuances?" + urlencode({
            "domain": query.official_domain,
            "expand": "dns_names",
            "include_subdomains": "true",
        })
        try:
            response = ctx.get(url, allowed_hosts=("api.certspotter.com",), retries=0)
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
        grouped: dict[str, dict] = {}
        for record in records:
            if not isinstance(record, dict):
                continue
            cert_id = record.get("id")
            cert_id_text = str(cert_id) if cert_id is not None else ""
            not_before = record.get("not_before") if isinstance(record.get("not_before"), str) else None
            not_after = record.get("not_after") if isinstance(record.get("not_after"), str) else None
            for raw_name in record.get("dns_names") or ():
                if not isinstance(raw_name, str):
                    continue
                raw_names += 1
                domain = normalize_host(raw_name)
                if not domain:
                    continue
                entry = grouped.setdefault(domain, {
                    "cert_ids": set(), "not_before": not_before, "not_after": not_after,
                })
                if cert_id_text:
                    entry["cert_ids"].add(cert_id_text)
                if not entry["not_before"] and not_before:
                    entry["not_before"] = not_before
                if not entry["not_after"] and not_after:
                    entry["not_after"] = not_after

        collected = utc_now()
        observations = []
        for domain in sorted(grouped)[: max(0, ctx.limit)]:
            entry = grouped[domain]
            cert_ids = tuple(sorted(entry["cert_ids"])[:5])
            observations.append(make_observation(
                domain=domain,
                source_id=self.source_id,
                source_kind=self.source_kind,
                source_record_id=record_id("certspotter", domain, *cert_ids),
                collected_at=collected,
                observed_at=None,
                certificate_id=cert_ids[0] if cert_ids else None,
                certificate_ids=cert_ids,
                cert_not_before=entry["not_before"],
                cert_not_after=entry["not_after"],
                metadata={"provider": "sslmate-certspotter", "scope": "exact domain/subdomains"},
            ))

        return SourceResult(
            source_id=self.source_id,
            status="ok" if observations else "empty",
            raw_records=len(records),
            raw_names=raw_names,
            unique_names=len(grouped),
            observations=tuple(observations),
            request_count=1,
            started_at=started,
            completed_at=collected,
            notes=(
                "Exact-domain query; cannot return unrelated brand misspellings. "
                "Anonymous API is for personal/evaluation use.",
            ),
        )
