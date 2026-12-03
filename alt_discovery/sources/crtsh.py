"""Certificate Transparency brand-substring discovery via crt.sh.

This is an independent, provenance-preserving implementation for the Task 3
PoC. PROTEUS already has a bounded crt.sh adapter in
``core/discovery/certificate_transparency.py``; this source adds certificate
issuance timestamps, per-source coverage counters and explicit freshness states.
It is not presented as a second independent CT authority: crt.sh is the same
upstream provider when both are used.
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


class CrtShSource(DiscoverySource):
    source_id = "crt.sh"
    source_kind = "certificate_transparency"
    description = "crt.sh certificate-name search for a brand substring"
    terms_url = "https://crt.sh/"
    rate_limit = "Maintainer-stated 60 requests/IP/minute (burst 5); no formal published license"
    requires_domain = False
    discovery_capability = (
        "Can return brand-containing names from a bare token (including misspellings "
        "that happen to contain the token), but only names with a logged certificate."
    )

    def discover(self, query, ctx: SourceContext) -> SourceResult:
        started = utc_now()
        token = query.brand_label
        if not token:
            return SourceResult(
                self.source_id, status="skipped", started_at=started,
                completed_at=started, error="no brand token",
            )
        # ``deduplicate=Y`` makes crt.sh time out on large brand queries in this
        # environment; the bounded client and pipeline dedupe on our side instead.
        url = "https://crt.sh/?" + urlencode({
            "q": f"%{token}%",
            "output": "json",
            "exclude": "expired",
        })
        try:
            response = ctx.get(url, allowed_hosts=("crt.sh",), retries=0)
        except Exception as exc:  # classified below
            return result_from_error(self, exc, started_at=started)

        if response.status == 404:
            return SourceResult(
                self.source_id, status="empty", request_count=1,
                started_at=started, completed_at=utc_now(),
                notes=("HTTP 404: no matching non-expired certificate records",),
            )
        if response.status != 200:
            return SourceResult(
                self.source_id,
                status=status_for_http(response.status),
                request_count=1,
                started_at=started,
                completed_at=utc_now(),
                error=f"HTTP {response.status}",
            )
        try:
            records = json.loads(response.body.decode("utf-8"))
        except (UnicodeError, ValueError) as exc:
            return SourceResult(
                self.source_id, status="error", request_count=1,
                started_at=started, completed_at=utc_now(),
                error=f"invalid JSON: {type(exc).__name__}",
            )
        if not isinstance(records, list):
            return SourceResult(
                self.source_id, status="error", request_count=1,
                started_at=started, completed_at=utc_now(),
                error="provider did not return a JSON array",
            )

        raw_names = 0
        grouped: dict[str, dict] = {}
        for record in records:
            if not isinstance(record, dict):
                continue
            names = str(record.get("name_value") or record.get("common_name") or "")
            cert_id = record.get("id")
            cert_id_text = str(cert_id) if cert_id is not None else ""
            not_before = record.get("not_before") if isinstance(record.get("not_before"), str) else None
            not_after = record.get("not_after") if isinstance(record.get("not_after"), str) else None
            issuer = str(record.get("issuer_name") or "")[:120]
            for raw_name in names.replace(",", "\n").splitlines():
                raw_names += 1
                domain = normalize_host(raw_name)
                if not domain:
                    continue
                entry = grouped.setdefault(domain, {
                    "cert_ids": set(), "not_before": not_before,
                    "not_after": not_after, "issuer": issuer,
                })
                if cert_id_text:
                    entry["cert_ids"].add(cert_id_text)
                if not entry["not_before"] and not_before:
                    entry["not_before"] = not_before
                if not entry["not_after"] and not_after:
                    entry["not_after"] = not_after
                if not entry["issuer"] and issuer:
                    entry["issuer"] = issuer

        collected = utc_now()
        observations = []
        for domain in sorted(grouped)[: max(0, ctx.limit)]:
            entry = grouped[domain]
            cert_ids = tuple(sorted(entry["cert_ids"])[:5])
            observations.append(make_observation(
                domain=domain,
                source_id=self.source_id,
                source_kind=self.source_kind,
                source_record_id=record_id("crt.sh", domain, *cert_ids),
                collected_at=collected,
                observed_at=None,
                certificate_id=cert_ids[0] if cert_ids else None,
                certificate_ids=cert_ids,
                cert_not_before=entry["not_before"],
                cert_not_after=entry["not_after"],
                metadata={
                    "issuer": entry["issuer"],
                    "certificate_count": str(len(entry["cert_ids"])),
                    "provider": "crt.sh",
                },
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
            notes=("Expired certificates excluded by query; certificate age is issuance age, not domain registration age.",),
        )
