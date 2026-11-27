"""Experimental discovery sources: fixture-backed and SSLMate CT adapter.

The live network fetch is never performed by this module. A caller may inject a
bounded fetcher for a controlled, approved evaluation; the default fetcher
raises so offline benchmarks cannot make provider requests.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Callable, Iterable, Protocol
from urllib.parse import urlencode

from core.intelligence.freshness import classify_freshness
from core.normalize import is_valid_domain, registrable_domain, to_ascii

from . import models

MAX_RESPONSE_BYTES = 1_000_000
MAX_OBSERVATIONS = 250
SSLMATE_ENDPOINT = "https://api.certspotter.com/v1/issuances"


class DiscoverySource(Protocol):
    source_id: str

    def discover(self, protected_domain: str, *, limit: int) -> models.DiscoveryBatch:
        ...


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _default_fetch(url: str, timeout: float, max_bytes: int) -> bytes:
    raise models.ProviderError("network fetch is disabled in this environment")


def _bounded_fetch(fetcher: Callable, url: str, timeout: float,
                   max_bytes: int) -> bytes:
    if not url.startswith(SSLMATE_ENDPOINT + "?"):
        raise models.ProviderError("unapproved endpoint")
    body = fetcher(url, timeout, max_bytes)
    if len(body) > max_bytes:
        raise models.ProviderResponseError("response too large")
    return body


class FixtureDiscoverySource:
    """Deterministic offline source used for functional validation."""

    source_id = "offline-fixture"

    def __init__(self, observations: Iterable[models.CandidateObservation]) -> None:
        self._observations = tuple(observations)

    def discover(self, protected_domain: str, *, limit: int) -> models.DiscoveryBatch:
        if limit <= 0:
            raise ValueError("limit must be positive")
        selected = [
            item for item in self._observations
            if item.protected_domain == protected_domain
        ][:limit]
        now = _now()
        return models.DiscoveryBatch(
            protected_domain=protected_domain,
            observations=tuple(selected),
            source_id=self.source_id,
            requested_at=now,
            completed_at=now,
            request_count=1,
        )


class SSLMateCTSource:
    """Bounded CT issuance adapter for approved controlled evaluation only."""

    source_id = "sslmate-ct-search"
    provider_id = "sslmate"
    upstream_id = "api.certspotter.com/v1/issuances"

    def __init__(self, fetcher: Callable | None = None, *, timeout: float = 15.0,
                 max_bytes: int = MAX_RESPONSE_BYTES) -> None:
        self._fetcher = fetcher or _default_fetch
        self._timeout = timeout
        self._max_bytes = max_bytes

    def _url(self, domain: str) -> str:
        query = urlencode({
            "domain": domain,
            "expand": "dns_names",
            "include_subdomains": "true",
        })
        return f"{SSLMATE_ENDPOINT}?{query}"

    def discover(self, protected_domain: str, *, limit: int) -> models.DiscoveryBatch:
        if limit <= 0:
            raise ValueError("limit must be positive")
        normalized = to_ascii(protected_domain).lower()
        if not is_valid_domain(normalized):
            raise ValueError("protected_domain must be a valid domain")
        requested = _now()
        url = self._url(normalized)
        try:
            body = _bounded_fetch(self._fetcher, url, self._timeout, self._max_bytes)
            records = json.loads(body.decode("utf-8"))
        except models.ProviderError:
            raise
        except (UnicodeError, ValueError, TypeError) as exc:
            raise models.ProviderResponseError(type(exc).__name__) from exc
        if not isinstance(records, list):
            raise models.ProviderResponseError("expected JSON array")
        if len(records) > MAX_OBSERVATIONS:
            raise models.ProviderResponseError("too many records")

        collected = _now()
        observations: list[models.CandidateObservation] = []
        seen: set[str] = set()
        for record in records:
            if not isinstance(record, dict):
                raise models.ProviderResponseError("non-object record")
            issuer = record.get("id")
            observed_at = record.get("not_before")
            upstream = str(issuer or "")[:models.MAX_SOURCE_RECORD_CHARS]
            if not upstream:
                continue
            freshness = classify_freshness(
                observed_at=observed_at, collected_at=collected,
                ttl_seconds=86400, historical=True, now=collected,
            ).value
            for name in record.get("dns_names") or ():
                if not isinstance(name, str):
                    raise models.ProviderResponseError("invalid dns name")
                domain = to_ascii(name).lower()
                if not is_valid_domain(domain) or domain in seen:
                    continue
                seen.add(domain)
                if registrable_domain(domain) == registrable_domain(normalized):
                    continue
                observations.append(models.CandidateObservation(
                    domain=domain,
                    protected_domain=normalized,
                    discovery_source=self.source_id,
                    discovery_method="certificate_transparency",
                    provider_id=self.provider_id,
                    upstream_id=self.upstream_id,
                    observed_at=observed_at,
                    collected_at=collected,
                    source_record_id=upstream,
                    discovery_reason="name appears in CT certificate SAN/CN",
                    source_confidence="MEDIUM",
                    source_independence="UNKNOWN",
                    freshness=freshness,
                    safe_metadata_ref="ct:issuance-id",
                    provenance={"endpoint": self.upstream_id},
                ))
                if len(observations) >= limit:
                    break
            if len(observations) >= limit:
                break
        return models.DiscoveryBatch(
            protected_domain=normalized,
            observations=tuple(observations),
            source_id=self.source_id,
            requested_at=requested,
            completed_at=collected,
            request_count=1,
            partial=len(records) >= MAX_OBSERVATIONS,
        )
