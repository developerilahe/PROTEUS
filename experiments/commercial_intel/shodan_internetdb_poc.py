"""Standalone Python Proof-of-Concept Client: Shodan InternetDB API.

Provider: Shodan (https://internetdb.shodan.io / https://www.shodan.io)
Official Documentation: https://internetdb.shodan.io/
Tested Endpoint: GET https://internetdb.shodan.io/{ip}

Authentication & Access Tiers:
- InternetDB is Shodan's official keyless fast IP-enrichment endpoint (updated weekly).
- Optional ``SHODAN_API_KEY`` environment variable is supported solely for audit/redaction
  consistency across the commercial PoC suite and is never transmitted in URLs.
- Licensing boundary: Free strictly for non-commercial research, personal, and
  educational evaluation; commercial product integration requires a Shodan
  Enterprise License.

Supported PROTEUS Intelligence Capabilities:
1. Reverse DNS & co-hosted hostname discovery (``hostnames`` array).
2. IP infrastructure intelligence (exposed TCP/UDP ``ports``, software ``cpes``,
   infrastructure ``tags`` such as cloud/cdn/vpn, and known ``vulns`` CVEs).

Basic Usage:
    python experiments/commercial_intel/shodan_internetdb_poc.py --ip 1.1.1.1
"""
from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass
import json
from pathlib import Path
import sys
from typing import Any

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from experiments.commercial_intel.base import (  # noqa: E402
    AuthenticationError,
    CommercialIntelError,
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
    validate_public_ip,
)

ENV_KEY_NAME = "SHODAN_API_KEY"
BASE_URL = "https://internetdb.shodan.io"


@dataclass(frozen=True, slots=True)
class InternetDBResult:
    """Structured reverse-DNS and host exposure intelligence from Shodan InternetDB."""

    provider: str
    endpoint: str
    ip: str
    found: bool
    collected_at: str
    hostnames: tuple[str, ...]
    ports: tuple[int, ...]
    cpes: tuple[str, ...]
    tags: tuple[str, ...]
    vulns: tuple[str, ...]
    rate_limit: RateLimitInfo
    budget: dict[str, int]
    elapsed_ms: float
    licensing_scope: str
    licensing_note: str

    def as_dict(self) -> dict[str, Any]:
        payload = asdict(self)
        payload["hostnames"] = list(self.hostnames)
        payload["ports"] = list(self.ports)
        payload["cpes"] = list(self.cpes)
        payload["tags"] = list(self.tags)
        payload["vulns"] = list(self.vulns)
        payload["rate_limit"] = self.rate_limit.as_dict()
        return payload


class ShodanInternetDBPoCClient:
    """Modular, read-only PoC client for Shodan InternetDB IP & reverse-DNS enrichment."""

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
            allowed_hosts=frozenset({"internetdb.shodan.io"}),
            allowed_path_prefixes=("/",),
        )

    def __repr__(self) -> str:
        return f"ShodanInternetDBPoCClient(api_key='***REDACTED***', remaining_requests={self.budget.remaining})"

    @classmethod
    def from_env(
        cls,
        *,
        env_file: str | Path | None = None,
        timeout: float = DEFAULT_TIMEOUT_SECONDS,
        max_requests: int = DEFAULT_MAX_REQUESTS,
    ) -> ShodanInternetDBPoCClient:
        secret = load_env_secret(ENV_KEY_NAME, env_file=env_file, required=False)
        return cls(api_key=secret, timeout=timeout, max_requests=max_requests)

    def lookup_ip(self, ip_address: str) -> InternetDBResult:
        """Look up reverse-DNS hostnames, open ports, CPEs, tags, and CVEs for ``ip_address``."""
        clean_ip = validate_public_ip(ip_address)
        url = f"{BASE_URL}/{clean_ip}"

        self.budget.consume_one()
        response = self._transport.send(HttpRequestSpec(url=url, method="GET", timeout=self._timeout))
        rate_limit = extract_rate_limit(response.headers)
        body_text = response.body.decode("utf-8", errors="replace")

        if response.status_code in (401, 403):
            raise AuthenticationError(
                f"Shodan InternetDB returned HTTP {response.status_code}: "
                f"{redact_secrets(body_text[:200], self._api_key)}",
                self._api_key,
                status_code=response.status_code,
            )
        if response.status_code == 429:
            raise RateLimitError(
                "Shodan InternetDB rate limit exceeded (HTTP 429)",
                self._api_key,
                status_code=429,
                rate_limit=rate_limit,
            )
        if response.status_code == 404:
            return InternetDBResult(
                provider="Shodan InternetDB",
                endpoint=f"{BASE_URL}/{{ip}}",
                ip=clean_ip,
                found=False,
                collected_at=utc_now_iso(),
                hostnames=(),
                ports=(),
                cpes=(),
                tags=(),
                vulns=(),
                rate_limit=rate_limit,
                budget=self.budget.as_dict(),
                elapsed_ms=response.elapsed_ms,
                licensing_scope="NON_COMMERCIAL_RESEARCH_ONLY",
                licensing_note=(
                    "Free for non-commercial research and educational use only; "
                    "commercial deployment requires a Shodan Enterprise License."
                ),
            )
        if response.status_code != 200:
            raise ProviderAPIError(
                f"Shodan InternetDB returned HTTP {response.status_code}: "
                f"{redact_secrets(body_text[:200], self._api_key)}",
                self._api_key,
                status_code=response.status_code,
            )

        try:
            payload = json.loads(body_text)
        except json.JSONDecodeError as exc:
            raise ProviderAPIError("Shodan InternetDB returned invalid JSON", self._api_key) from exc
        if not isinstance(payload, dict):
            raise ProviderAPIError("Shodan InternetDB JSON root must be an object", self._api_key)

        hostnames = tuple(
            sorted({str(h).strip().lower() for h in payload.get("hostnames", []) if isinstance(h, str) and h.strip()})
        )
        ports = tuple(
            sorted({p for p in payload.get("ports", []) if isinstance(p, int) and not isinstance(p, bool)})
        )
        cpes = tuple(sorted({str(c).strip() for c in payload.get("cpes", []) if isinstance(c, str) and c.strip()}))
        tags = tuple(sorted({str(t).strip() for t in payload.get("tags", []) if isinstance(t, str) and t.strip()}))
        vulns = tuple(sorted({str(v).strip() for v in payload.get("vulns", []) if isinstance(v, str) and v.strip()}))

        return InternetDBResult(
            provider="Shodan InternetDB",
            endpoint=f"{BASE_URL}/{{ip}}",
            ip=clean_ip,
            found=True,
            collected_at=utc_now_iso(),
            hostnames=hostnames,
            ports=ports,
            cpes=cpes,
            tags=tags,
            vulns=vulns,
            rate_limit=rate_limit,
            budget=self.budget.as_dict(),
            elapsed_ms=response.elapsed_ms,
            licensing_scope="NON_COMMERCIAL_RESEARCH_ONLY",
            licensing_note=(
                "Free for non-commercial research and educational use only; "
                "commercial deployment requires a Shodan Enterprise License."
            ),
        )


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Standalone Shodan InternetDB reverse-DNS & IP infrastructure PoC client."
    )
    parser.add_argument("--ip", required=True, help="Public IPv4 or IPv6 address to enrich.")
    parser.add_argument("--env-file", help="Optional path to .env file.")
    parser.add_argument("--format", choices=("json", "summary"), default="summary")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _build_arg_parser().parse_args(argv)
    try:
        client = ShodanInternetDBPoCClient.from_env(env_file=args.env_file, max_requests=2)
        result = client.lookup_ip(args.ip)
    except CommercialIntelError as exc:
        print(json.dumps({"status": "error", "error_kind": exc.error_kind, "message": str(exc)}, indent=2))
        return 1

    if args.format == "json":
        print(json.dumps(result.as_dict(), indent=2))
    else:
        print(f"[Shodan InternetDB] ip={result.ip} found={result.found} scope={result.licensing_scope}")
        print(f"  Hostnames ({len(result.hostnames)}): {list(result.hostnames)}")
        print(f"  Open ports ({len(result.ports)}): {list(result.ports)}")
        print(f"  CPEs: {list(result.cpes)} | Tags: {list(result.tags)} | Vulns: {list(result.vulns)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
