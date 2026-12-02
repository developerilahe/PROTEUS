"""Standalone Python Proof-of-Concept Client: Mnemonic Argus PassiveDNS API v3.

Provider: mnemonic AS (https://www.mnemonic.io / https://passivedns.mnemonic.no)
Official Documentation: https://docs.mnemonic.no/display/PUBLIC/PassiveDNS+Integration+Guide
Tested Endpoint: GET https://api.mnemonic.no/pdns/v3/{query}?limit=<n>

Authentication & Access Tiers:
- Optional environment variable: ``MNEMONIC_API_KEY`` sent via ``Argus-API-Key`` header.
- Verified unauthenticated public tier: Returns ``TLP:WHITE`` passive DNS records
  (capped at ``limit <= 1000``, default 25; throttled around 10 req/min, 1,000/day).
- Authenticated customer/partner tier: Unlocks ``limit <= 10000`` and authorized
  customer feeds.

Supported PROTEUS Intelligence Capabilities:
1. Historical DNS (forward domain -> historical A, AAAA, CNAME, MX, NS, TXT records
   with first/last seen timestamps, observation counts, and TTL bounds).
2. Reverse DNS & IP passive co-tenancy (IP -> historical domains resolving to that IP).

Basic Usage:
    python experiments/commercial_intel/mnemonic_pdns_poc.py --mode domain --target usps.com --limit 5
    python experiments/commercial_intel/mnemonic_pdns_poc.py --mode ip --target 93.184.215.14 --limit 5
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
    ms_timestamp_to_iso,
    redact_secrets,
    utc_now_iso,
    validate_domain,
    validate_public_ip,
)

ENV_KEY_NAME = "MNEMONIC_API_KEY"
BASE_URL = "https://api.mnemonic.no/pdns/v3"
ALLOWED_RRTYPES = frozenset({"a", "aaaa", "cname", "mx", "ns", "ptr", "soa", "txt"})


@dataclass(frozen=True, slots=True)
class PassiveDnsRecord:
    """One historical passive DNS observation from Mnemonic PassiveDNS v3."""

    query: str
    answer: str
    rrtype: str
    rrclass: str
    tlp: str
    times_observed: int
    min_ttl: int | None
    max_ttl: int | None
    first_seen_at: str | None
    last_seen_at: str | None
    created_at: str | None
    last_updated_at: str | None

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True, slots=True)
class MnemonicPdnsResult:
    """Structured response envelope for Mnemonic PassiveDNS lookups."""

    provider: str
    endpoint: str
    mode: str
    target: str
    authenticated: bool
    collected_at: str
    total_count: int
    returned_count: int
    unique_domains: tuple[str, ...]
    unique_ips: tuple[str, ...]
    records: tuple[PassiveDnsRecord, ...]
    rate_limit: RateLimitInfo
    budget: dict[str, int]
    elapsed_ms: float
    licensing_note: str

    def as_dict(self) -> dict[str, Any]:
        payload = asdict(self)
        payload["unique_domains"] = list(self.unique_domains)
        payload["unique_ips"] = list(self.unique_ips)
        payload["records"] = [rec.as_dict() for rec in self.records]
        payload["rate_limit"] = self.rate_limit.as_dict()
        return payload


class MnemonicPassiveDnsPoCClient:
    """Modular, read-only PoC client for Mnemonic Argus PassiveDNS v3."""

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
            allowed_hosts=frozenset({"api.mnemonic.no"}),
            allowed_path_prefixes=("/pdns/v3/",),
        )

    def __repr__(self) -> str:
        return (
            f"MnemonicPassiveDnsPoCClient(authenticated={self._api_key is not None}, "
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
    ) -> MnemonicPassiveDnsPoCClient:
        secret = load_env_secret(ENV_KEY_NAME, env_file=env_file, required=require_key)
        return cls(api_key=secret, timeout=timeout, max_requests=max_requests)

    def _headers(self) -> dict[str, str]:
        if self._api_key is not None:
            return {"Argus-API-Key": self._api_key.reveal()}
        return {}

    def _query(
        self,
        target: str,
        *,
        mode: str,
        rrtype: str | None = None,
        limit: int = 10,
    ) -> MnemonicPdnsResult:
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 100:
            raise ConfigurationError("limit must be an integer between 1 and 100 for controlled PoC queries")
        params: dict[str, str] = {"limit": str(limit)}
        if rrtype is not None:
            cleaned_rr = rrtype.strip().lower()
            if cleaned_rr not in ALLOWED_RRTYPES:
                raise ConfigurationError(f"Unsupported rrtype {rrtype!r}; choose from {sorted(ALLOWED_RRTYPES)}")
            params["rrType"] = cleaned_rr.upper()

        encoded_target = urllib.parse.quote(target, safe=":")
        endpoint_url = f"{BASE_URL}/{encoded_target}?{urllib.parse.urlencode(params)}"

        self.budget.consume_one()
        response = self._transport.send(
            HttpRequestSpec(url=endpoint_url, method="GET", headers=self._headers(), timeout=self._timeout)
        )
        rate_limit = extract_rate_limit(response.headers)
        body_text = response.body.decode("utf-8", errors="replace")

        if response.status_code in (401, 403):
            raise AuthenticationError(
                f"Mnemonic PassiveDNS authentication failed (HTTP {response.status_code}): "
                f"{redact_secrets(body_text[:240], self._api_key)}",
                self._api_key,
                status_code=response.status_code,
            )
        # Mnemonic PassiveDNS returns HTTP 402 ResourceLimitExceeded when minute/daily rate limits are hit.
        if response.status_code in (402, 429):
            raise RateLimitError(
                f"Mnemonic PassiveDNS rate/resource limit exceeded (HTTP {response.status_code}): "
                f"{redact_secrets(body_text[:240], self._api_key)}",
                self._api_key,
                status_code=response.status_code,
                rate_limit=rate_limit,
            )
        if response.status_code != 200:
            raise ProviderAPIError(
                f"Mnemonic PassiveDNS returned HTTP {response.status_code}: "
                f"{redact_secrets(body_text[:240], self._api_key)}",
                self._api_key,
                status_code=response.status_code,
            )

        try:
            payload = json.loads(body_text)
        except json.JSONDecodeError as exc:
            raise ProviderAPIError("Mnemonic PassiveDNS returned invalid JSON", self._api_key) from exc
        if not isinstance(payload, dict) or not isinstance(payload.get("data"), list):
            raise ProviderAPIError("Mnemonic PassiveDNS JSON missing 'data' list", self._api_key)

        records: list[PassiveDnsRecord] = []
        domains: set[str] = set()
        ips: set[str] = set()

        for row in payload["data"][:limit]:
            if not isinstance(row, dict):
                continue
            q_val = str(row.get("query") or "").strip().lower()
            ans_val = str(row.get("answer") or "").strip().lower()
            rr_val = str(row.get("rrtype") or "").strip().lower()
            if not q_val or not ans_val:
                continue
            if not q_val.endswith(".arpa"):
                domains.add(q_val)
            if rr_val in ("a", "aaaa"):
                ips.add(ans_val)
            elif "." in ans_val and not ans_val.endswith(".arpa"):
                domains.add(ans_val)

            records.append(
                PassiveDnsRecord(
                    query=q_val,
                    answer=ans_val,
                    rrtype=rr_val,
                    rrclass=str(row.get("rrclass") or "in").lower(),
                    tlp=str(row.get("tlp") or "white").lower(),
                    times_observed=int(row["times"]) if isinstance(row.get("times"), int) else 0,
                    min_ttl=row.get("minTtl") if isinstance(row.get("minTtl"), int) else None,
                    max_ttl=row.get("maxTtl") if isinstance(row.get("maxTtl"), int) else None,
                    first_seen_at=ms_timestamp_to_iso(row.get("firstSeenTimestamp")),
                    last_seen_at=ms_timestamp_to_iso(row.get("lastSeenTimestamp")),
                    created_at=ms_timestamp_to_iso(row.get("createdTimestamp")),
                    last_updated_at=ms_timestamp_to_iso(row.get("lastUpdatedTimestamp")),
                )
            )

        count_raw = payload.get("count")
        total_count = int(count_raw) if isinstance(count_raw, int) and not isinstance(count_raw, bool) else len(records)

        return MnemonicPdnsResult(
            provider="Mnemonic PassiveDNS",
            endpoint=f"{BASE_URL}/{{query}}",
            mode=mode,
            target=target,
            authenticated=self._api_key is not None,
            collected_at=utc_now_iso(),
            total_count=total_count,
            returned_count=len(records),
            unique_domains=tuple(sorted(domains)),
            unique_ips=tuple(sorted(ips)),
            records=tuple(records),
            rate_limit=rate_limit,
            budget=self.budget.as_dict(),
            elapsed_ms=response.elapsed_ms,
            licensing_note=(
                "Unauthenticated records are TLP:WHITE for internal threat research; "
                "building a competing commercial passive DNS service is prohibited without written consent."
            ),
        )

    def lookup_historical_dns(
        self,
        domain: str,
        *,
        rrtype: str | None = None,
        limit: int = 10,
    ) -> MnemonicPdnsResult:
        """Retrieve historical DNS resolutions for ``domain``."""
        clean_domain = validate_domain(domain)
        return self._query(clean_domain, mode="historical_dns", rrtype=rrtype, limit=limit)

    def lookup_reverse_ip_dns(self, ip_address: str, *, limit: int = 10) -> MnemonicPdnsResult:
        """Retrieve historical domains observed resolving to ``ip_address``."""
        clean_ip = validate_public_ip(ip_address)
        return self._query(clean_ip, mode="reverse_ip_pdns", limit=limit)


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Standalone Mnemonic Argus PassiveDNS v3 historical & reverse DNS PoC client."
    )
    parser.add_argument("--mode", choices=("domain", "ip"), default="domain")
    parser.add_argument("--target", required=True, help="Domain name (for domain mode) or public IP (for ip mode).")
    parser.add_argument("--rrtype", help="Optional DNS RRtype filter (A, AAAA, CNAME, MX, NS, TXT).")
    parser.add_argument("--limit", type=int, default=5, help="Max records to return (1..100).")
    parser.add_argument("--env-file", help="Optional path to .env file containing MNEMONIC_API_KEY.")
    parser.add_argument("--format", choices=("json", "summary"), default="summary")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _build_arg_parser().parse_args(argv)
    try:
        client = MnemonicPassiveDnsPoCClient.from_env(env_file=args.env_file, max_requests=2)
        if args.mode == "domain":
            result = client.lookup_historical_dns(args.target, rrtype=args.rrtype, limit=args.limit)
        else:
            result = client.lookup_reverse_ip_dns(args.target, limit=args.limit)
    except CommercialIntelError as exc:
        print(json.dumps({"status": "error", "error_kind": exc.error_kind, "message": str(exc)}, indent=2))
        return 1

    if args.format == "json":
        print(json.dumps(result.as_dict(), indent=2))
    else:
        print(f"[Mnemonic PassiveDNS] mode={result.mode} target={result.target} total={result.total_count}")
        for rec in result.records:
            seen_start = rec.first_seen_at or rec.created_at or "unknown"
            seen_end = rec.last_seen_at or rec.last_updated_at or "unknown"
            print(
                f"  - {rec.query} ({rec.rrtype.upper()}) -> {rec.answer} "
                f"[times={rec.times_observed}, window={seen_start}..{seen_end}, tlp={rec.tlp}]"
            )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
