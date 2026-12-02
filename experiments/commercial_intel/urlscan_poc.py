"""Standalone Python Proof-of-Concept Client: urlscan.io Search API.

Provider: urlscan GmbH (https://urlscan.io)
Official Documentation: https://urlscan.io/docs/api/
Tested Endpoint: GET https://urlscan.io/api/v1/search/?q=<query>&size=<n>
Optional Quota Endpoint: GET https://urlscan.io/user/quotas/

Authentication & Access Tiers:
- Optional environment variable: ``URLSCAN_API_KEY`` passed via ``API-Key`` HTTP header.
- Verified public unauthenticated search quota: 30 requests/minute (IP-scoped,
  30-day search horizon via ``search_date_limit_days: 30``).
- Registered free user tier (with ``URLSCAN_API_KEY``): ~1,000 searches/day.
- Never triggers active website scans (``POST /api/v1/scan/`` is intentionally
  excluded); performs passive index queries only.

Supported PROTEUS Intelligence Capabilities:
1. Domain keyword discovery (``keyword`` mode)
2. Newly registered domain (NRD) discovery via ``apexDomainAgeDays`` (``nrd`` mode)
3. Related domain discovery via off-domain HTTP redirects (``related`` mode)
4. Reverse IP co-hosted web domain discovery (``reverse-ip`` mode)

Basic Usage:
    # Unauthenticated free public tier (or export URLSCAN_API_KEY first):
    python experiments/commercial_intel/urlscan_poc.py --mode keyword --query usps --exclude-apex usps.com --limit 5
    python experiments/commercial_intel/urlscan_poc.py --mode nrd --query usps --max-age-days 30 --exclude-apex usps.com
    python experiments/commercial_intel/urlscan_poc.py --mode related --domain usps.com --limit 5
"""
from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass
import json
from pathlib import Path
import sys
from typing import Any
import urllib.parse

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from experiments.commercial_intel.base import (  # noqa: E402
    AuthenticationError,
    CommercialIntelError,
    ConfigurationError,
    DEFAULT_MAX_REQUESTS,
    DEFAULT_TIMEOUT_SECONDS,
    HttpRequestSpec,
    HttpTransport,
    ProviderAPIError,
    RateLimitError,
    RateLimitInfo,
    RequestBudget,
    SafeHttpsTransport,
    Secret,
    extract_rate_limit,
    load_env_secret,
    redact_secrets,
    utc_now_iso,
    validate_domain,
    validate_keyword,
    validate_public_ip,
)

ENV_KEY_NAME = "URLSCAN_API_KEY"
SEARCH_ENDPOINT = "https://urlscan.io/api/v1/search/"
QUOTA_ENDPOINT = "https://urlscan.io/user/quotas/"


@dataclass(frozen=True, slots=True)
class UrlscanObservation:
    """Structured domain & infrastructure observation from urlscan.io search."""

    scan_id: str
    observed_at: str | None
    task_domain: str
    task_apex_domain: str | None
    page_domain: str | None
    page_apex_domain: str | None
    redirected: str | None
    ip: str | None
    asn: str | None
    asn_name: str | None
    server: str | None
    tls_issuer: str | None
    tls_valid_from: str | None
    domain_age_days: int | None
    apex_domain_age_days: int | None
    http_status: str | int | None
    page_title: str | None

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True, slots=True)
class UrlscanSearchResult:
    """Structured response envelope for one urlscan.io discovery query."""

    provider: str
    endpoint: str
    mode: str
    query: str
    authenticated: bool
    collected_at: str
    total_available: int
    search_date_limit_days: int | None
    unique_task_domains: tuple[str, ...]
    unique_page_domains: tuple[str, ...]
    observations: tuple[UrlscanObservation, ...]
    rate_limit: RateLimitInfo
    budget: dict[str, int]
    elapsed_ms: float
    licensing_note: str

    def as_dict(self) -> dict[str, Any]:
        payload = asdict(self)
        payload["unique_task_domains"] = list(self.unique_task_domains)
        payload["unique_page_domains"] = list(self.unique_page_domains)
        payload["observations"] = [obs.as_dict() for obs in self.observations]
        payload["rate_limit"] = self.rate_limit.as_dict()
        return payload


class UrlscanPoCClient:
    """Modular, read-only PoC client for urlscan.io passive search intelligence."""

    def __init__(
        self,
        *,
        api_key: Secret | None = None,
        transport: HttpTransport | None = None,
        timeout: float = DEFAULT_TIMEOUT_SECONDS,
        max_requests: int = DEFAULT_MAX_REQUESTS,
    ) -> None:
        self._api_key = api_key
        self._timeout = timeout
        self.budget = RequestBudget(max_requests=max_requests)
        self._transport = transport or SafeHttpsTransport(
            allowed_hosts=frozenset({"urlscan.io"}),
            allowed_path_prefixes=("/api/v1/search/", "/user/quotas/"),
        )

    def __repr__(self) -> str:
        return (
            f"UrlscanPoCClient(authenticated={self._api_key is not None}, "
            f"api_key='***REDACTED***', remaining_requests={self.budget.remaining})"
        )

    @classmethod
    def from_env(
        cls,
        *,
        env_file: str | Path | None = None,
        require_key: bool = False,
        timeout: float = DEFAULT_TIMEOUT_SECONDS,
        max_requests: int = DEFAULT_MAX_REQUESTS,
    ) -> UrlscanPoCClient:
        secret = load_env_secret(ENV_KEY_NAME, env_file=env_file, required=require_key)
        return cls(api_key=secret, timeout=timeout, max_requests=max_requests)

    def _headers(self) -> dict[str, str]:
        if self._api_key is not None:
            return {"API-Key": self._api_key.reveal()}
        return {}

    def _execute_json(self, url: str) -> tuple[dict[str, Any], RateLimitInfo, float]:
        self.budget.consume_one()
        response = self._transport.send(
            HttpRequestSpec(url=url, method="GET", headers=self._headers(), timeout=self._timeout)
        )
        rate_limit = extract_rate_limit(response.headers)
        body_text = response.body.decode("utf-8", errors="replace")

        if response.status_code in (401, 403):
            raise AuthenticationError(
                f"urlscan.io authentication failed (HTTP {response.status_code}): "
                f"{redact_secrets(body_text[:240], self._api_key)}",
                self._api_key,
                status_code=response.status_code,
            )
        if response.status_code == 429:
            raise RateLimitError(
                f"urlscan.io rate limit exceeded (HTTP 429; remaining={rate_limit.remaining}, "
                f"reset={rate_limit.reset})",
                self._api_key,
                status_code=429,
                rate_limit=rate_limit,
            )
        if response.status_code != 200:
            raise ProviderAPIError(
                f"urlscan.io returned HTTP {response.status_code}: "
                f"{redact_secrets(body_text[:240], self._api_key)}",
                self._api_key,
                status_code=response.status_code,
            )
        try:
            parsed = json.loads(body_text)
        except json.JSONDecodeError as exc:
            raise ProviderAPIError("urlscan.io returned invalid JSON payload", self._api_key) from exc
        if not isinstance(parsed, dict):
            raise ProviderAPIError("urlscan.io JSON root must be an object", self._api_key)
        return parsed, rate_limit, response.elapsed_ms

    def search(self, query: str, *, mode: str = "custom", limit: int = 10) -> UrlscanSearchResult:
        """Execute one passive Elasticsearch query against ``/api/v1/search/``."""
        if not isinstance(query, str) or not query.strip():
            raise ConfigurationError("Search query must be a non-empty string")
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 50:
            raise ConfigurationError("limit must be an integer between 1 and 50")

        encoded = urllib.parse.urlencode({"q": query.strip(), "size": str(limit)})
        payload, rate_limit, elapsed_ms = self._execute_json(f"{SEARCH_ENDPOINT}?{encoded}")
        raw_results = payload.get("results")
        if not isinstance(raw_results, list):
            raise ProviderAPIError("urlscan.io response missing 'results' array", self._api_key)

        observations: list[UrlscanObservation] = []
        task_domains: set[str] = set()
        page_domains: set[str] = set()

        for item in raw_results[:limit]:
            if not isinstance(item, dict):
                continue
            task = item.get("task") if isinstance(item.get("task"), dict) else {}
            page = item.get("page") if isinstance(item.get("page"), dict) else {}
            t_dom = str(task.get("domain") or "").strip().lower()
            p_dom = str(page.get("domain") or "").strip().lower() or None
            if not t_dom:
                continue
            task_domains.add(t_dom)
            if p_dom:
                page_domains.add(p_dom)
            observations.append(
                UrlscanObservation(
                    scan_id=str(item.get("_id") or task.get("uuid") or ""),
                    observed_at=str(task.get("time")) if task.get("time") else None,
                    task_domain=t_dom,
                    task_apex_domain=str(task.get("apexDomain")).lower() if task.get("apexDomain") else None,
                    page_domain=p_dom,
                    page_apex_domain=str(page.get("apexDomain")).lower() if page.get("apexDomain") else None,
                    redirected=str(page.get("redirected")) if page.get("redirected") else None,
                    ip=str(page.get("ip")) if page.get("ip") else None,
                    asn=str(page.get("asn")) if page.get("asn") else None,
                    asn_name=str(page.get("asnname")) if page.get("asnname") else None,
                    server=str(page.get("server")) if page.get("server") else None,
                    tls_issuer=str(page.get("tlsIssuer")) if page.get("tlsIssuer") else None,
                    tls_valid_from=str(page.get("tlsValidFrom")) if page.get("tlsValidFrom") else None,
                    domain_age_days=page.get("domainAgeDays") if isinstance(page.get("domainAgeDays"), int) else None,
                    apex_domain_age_days=(
                        page.get("apexDomainAgeDays") if isinstance(page.get("apexDomainAgeDays"), int) else None
                    ),
                    http_status=page.get("status"),
                    page_title=redact_secrets(page.get("title") or "", self._api_key, redact_emails=True)[:160] or None,
                )
            )

        total = payload.get("total")
        total_int = int(total) if isinstance(total, int) and not isinstance(total, bool) else len(observations)
        date_limit = payload.get("search_date_limit_days")
        date_limit_int = int(date_limit) if isinstance(date_limit, int) and not isinstance(date_limit, bool) else None

        return UrlscanSearchResult(
            provider="urlscan.io",
            endpoint=SEARCH_ENDPOINT,
            mode=mode,
            query=query.strip(),
            authenticated=self._api_key is not None,
            collected_at=utc_now_iso(),
            total_available=total_int,
            search_date_limit_days=date_limit_int,
            unique_task_domains=tuple(sorted(task_domains)),
            unique_page_domains=tuple(sorted(page_domains)),
            observations=tuple(observations),
            rate_limit=rate_limit,
            budget=self.budget.as_dict(),
            elapsed_ms=elapsed_ms,
            licensing_note=(
                "Free/public search tier is restricted to individual security research and evaluation; "
                "commercial product automation requires a urlscan Pro subscription."
            ),
        )

    def _keyword_domain_clause(self, clean_kw: str) -> str:
        """Build domain wildcard clause respecting urlscan anonymous syntax rules.

        Empirically verified: anonymous requests return HTTP 403 on leading
        wildcards (``*keyword*``), whereas prefix wildcards (``keyword*``) succeed
        on the unauthenticated tier and ``*keyword*`` is unlocked with ``URLSCAN_API_KEY``.
        """
        pattern = f"*{clean_kw}*" if self._api_key is not None else f"{clean_kw}*"
        return f"task.domain:{pattern}"

    def discover_keyword_domains(
        self,
        keyword: str,
        *,
        exclude_apex: str | None = None,
        limit: int = 10,
    ) -> UrlscanSearchResult:
        """Discover observed domains matching ``keyword`` (excluding official apex if given)."""
        clean_kw = validate_keyword(keyword)
        q = self._keyword_domain_clause(clean_kw)
        if exclude_apex:
            apex = validate_domain(exclude_apex)
            q += f" AND NOT task.apexDomain:{apex}"
        return self.search(q, mode="keyword_discovery", limit=limit)

    def discover_newly_registered_domains(
        self,
        keyword: str,
        *,
        max_age_days: int = 30,
        exclude_apex: str | None = None,
        limit: int = 10,
    ) -> UrlscanSearchResult:
        """Discover newly registered domains matching ``keyword`` via ``apexDomainAgeDays``."""
        if isinstance(max_age_days, bool) or not isinstance(max_age_days, int) or not 1 <= max_age_days <= 365:
            raise ConfigurationError("max_age_days must be between 1 and 365")
        clean_kw = validate_keyword(keyword)
        q = f"{self._keyword_domain_clause(clean_kw)} AND page.apexDomainAgeDays:[0 TO {max_age_days}]"
        if exclude_apex:
            apex = validate_domain(exclude_apex)
            q += f" AND NOT task.apexDomain:{apex}"
        return self.search(q, mode="nrd_discovery", limit=limit)

    def discover_related_redirect_domains(
        self,
        official_apex_domain: str,
        *,
        limit: int = 10,
    ) -> UrlscanSearchResult:
        """Discover external domains whose scanned pages redirected to ``official_apex_domain``."""
        apex = validate_domain(official_apex_domain)
        q = f"page.apexDomain:{apex} AND NOT task.apexDomain:{apex}"
        return self.search(q, mode="related_redirect_discovery", limit=limit)

    def lookup_reverse_ip(self, ip_address: str, *, limit: int = 10) -> UrlscanSearchResult:
        """Discover domains observed resolving to a public IPv4/IPv6 address."""
        clean_ip = validate_public_ip(ip_address)
        escaped_ip = clean_ip.replace(":", r"\:")
        return self.search(f"page.ip:{escaped_ip}", mode="reverse_ip", limit=limit)


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Standalone urlscan.io passive domain & infrastructure intelligence PoC client."
    )
    parser.add_argument(
        "--mode",
        choices=("keyword", "nrd", "related", "reverse-ip"),
        default="keyword",
        help="Intelligence discovery capability to execute.",
    )
    parser.add_argument("--query", help="Brand keyword (for keyword/nrd modes) or IP (for reverse-ip).")
    parser.add_argument("--domain", help="Official apex domain (required for related mode).")
    parser.add_argument("--exclude-apex", help="Official apex domain to exclude in keyword/nrd modes.")
    parser.add_argument("--max-age-days", type=int, default=30, help="Max apex age in days for nrd mode.")
    parser.add_argument("--limit", type=int, default=5, help="Maximum observations to retrieve (1..50).")
    parser.add_argument("--env-file", help="Optional path to .env file containing URLSCAN_API_KEY.")
    parser.add_argument("--format", choices=("json", "summary"), default="summary")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _build_arg_parser().parse_args(argv)
    try:
        client = UrlscanPoCClient.from_env(env_file=args.env_file, max_requests=2)
        if args.mode == "keyword":
            if not args.query:
                raise ConfigurationError("--query is required for --mode keyword")
            result = client.discover_keyword_domains(
                args.query, exclude_apex=args.exclude_apex, limit=args.limit
            )
        elif args.mode == "nrd":
            if not args.query:
                raise ConfigurationError("--query is required for --mode nrd")
            result = client.discover_newly_registered_domains(
                args.query,
                max_age_days=args.max_age_days,
                exclude_apex=args.exclude_apex,
                limit=args.limit,
            )
        elif args.mode == "related":
            if not args.domain:
                raise ConfigurationError("--domain is required for --mode related")
            result = client.discover_related_redirect_domains(args.domain, limit=args.limit)
        else:
            if not args.query:
                raise ConfigurationError("--query <IP> is required for --mode reverse-ip")
            result = client.lookup_reverse_ip(args.query, limit=args.limit)
    except CommercialIntelError as exc:
        print(json.dumps({"status": "error", "error_kind": exc.error_kind, "message": str(exc)}, indent=2))
        return 1

    if args.format == "json":
        print(json.dumps(result.as_dict(), indent=2))
    else:
        print(f"[urlscan.io] mode={result.mode} authenticated={result.authenticated}")
        print(f"Query: {result.query}")
        print(
            f"Total matches: {result.total_available} | Returned: {len(result.observations)} | "
            f"RateLimit remaining: {result.rate_limit.remaining}/{result.rate_limit.limit}"
        )
        for obs in result.observations:
            print(
                f"  - task={obs.task_domain} -> page={obs.page_domain} "
                f"(ip={obs.ip}, asn={obs.asn}, apex_age_days={obs.apex_domain_age_days}, observed={obs.observed_at})"
            )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
