"""Standalone Python Proof-of-Concept Client: SSLMate CertSpotter CT API v1.

Provider: Opsmate, Inc. / SSLMate (https://sslmate.com/certspotter)
Official Documentation: https://sslmate.com/help/reference/ct_search_api_v1
Tested Endpoint: GET https://api.certspotter.com/v1/issuances

Authentication & Access Tiers:
- Optional environment variable: ``CERTSPOTTER_API_KEY`` passed via
  ``Authorization: Bearer <token>`` HTTP header.
- Verified Small ($0/month Free) Tier:
  - 100 single-hostname queries/hour (``include_subdomains=false``)
  - 10 full-domain queries/hour (``include_subdomains=true``)
  - Max burst: 75 queries/minute, 5 queries/second; exposes ``x-ratelimit-limit``
    and ``x-ratelimit-remaining`` response headers.

Supported PROTEUS Intelligence Capabilities:
1. Related domain discovery via multi-SAN X.509 certificates (``dns_names`` outside
   the queried apex domain).
2. Subdomain discovery & historical/current certificate issuance tracking with
   cryptographic SHA-256 certificate & public-key fingerprints (``cert_sha256``,
   ``tbs_sha256``, ``pubkey_sha256``) unavailable in ``crt.sh`` JSON summaries.

Basic Usage:
    python experiments/commercial_intel/certspotter_poc.py --domain usps.com --limit 10
    python experiments/commercial_intel/certspotter_poc.py --domain example.com --include-subdomains --limit 10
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
)

ENV_KEY_NAME = "CERTSPOTTER_API_KEY"
ISSUANCES_ENDPOINT = "https://api.certspotter.com/v1/issuances"


@dataclass(frozen=True, slots=True)
class CertIssuanceRecord:
    """Structured X.509 Certificate Transparency issuance from SSLMate CertSpotter."""

    issuance_id: str
    cert_sha256: str | None
    tbs_sha256: str | None
    pubkey_sha256: str | None
    dns_names: tuple[str, ...]
    issuer_friendly_name: str | None
    issuer_name: str | None
    not_before: str | None
    not_after: str | None
    revoked: bool | None

    def as_dict(self) -> dict[str, Any]:
        payload = asdict(self)
        payload["dns_names"] = list(self.dns_names)
        return payload


@dataclass(frozen=True, slots=True)
class CertSpotterDiscoveryResult:
    """Structured response envelope for SSLMate CertSpotter issuance & SAN pivoting."""

    provider: str
    endpoint: str
    domain: str
    include_subdomains: bool
    authenticated: bool
    collected_at: str
    issuance_count: int
    discovered_subdomains: tuple[str, ...]
    related_external_domains: tuple[str, ...]
    unique_pubkey_hashes: tuple[str, ...]
    issuances: tuple[CertIssuanceRecord, ...]
    rate_limit: RateLimitInfo
    budget: dict[str, int]
    elapsed_ms: float
    licensing_note: str

    def as_dict(self) -> dict[str, Any]:
        payload = asdict(self)
        payload["discovered_subdomains"] = list(self.discovered_subdomains)
        payload["related_external_domains"] = list(self.related_external_domains)
        payload["unique_pubkey_hashes"] = list(self.unique_pubkey_hashes)
        payload["issuances"] = [item.as_dict() for item in self.issuances]
        payload["rate_limit"] = self.rate_limit.as_dict()
        return payload


class CertSpotterPoCClient:
    """Modular, read-only PoC client for SSLMate CertSpotter v1."""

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
            allowed_hosts=frozenset({"api.certspotter.com"}),
            allowed_path_prefixes=("/v1/issuances",),
        )

    def __repr__(self) -> str:
        return (
            f"CertSpotterPoCClient(authenticated={self._api_key is not None}, "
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
    ) -> CertSpotterPoCClient:
        secret = load_env_secret(ENV_KEY_NAME, env_file=env_file, required=require_key)
        return cls(api_key=secret, timeout=timeout, max_requests=max_requests)

    def _headers(self) -> dict[str, str]:
        if self._api_key is not None:
            return {"Authorization": f"Bearer {self._api_key.reveal()}"}
        return {}

    def discover_issuances(
        self,
        domain: str,
        *,
        include_subdomains: bool = False,
        limit: int = 20,
    ) -> CertSpotterDiscoveryResult:
        """Query CT issuances for ``domain`` and pivot across multi-SAN ``dns_names``."""
        clean_domain = validate_domain(domain)
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 100:
            raise ConfigurationError("limit must be an integer between 1 and 100")

        query = urllib.parse.urlencode(
            [
                ("domain", clean_domain),
                ("include_subdomains", "true" if include_subdomains else "false"),
                ("expand", "dns_names"),
                ("expand", "issuer"),
            ]
        )
        url = f"{ISSUANCES_ENDPOINT}?{query}"

        self.budget.consume_one()
        response = self._transport.send(
            HttpRequestSpec(url=url, method="GET", headers=self._headers(), timeout=self._timeout)
        )
        rate_limit = extract_rate_limit(response.headers)
        body_text = response.body.decode("utf-8", errors="replace")

        if response.status_code in (401, 403):
            raise AuthenticationError(
                f"CertSpotter authentication failed (HTTP {response.status_code}): "
                f"{redact_secrets(body_text[:240], self._api_key)}",
                self._api_key,
                status_code=response.status_code,
            )
        if response.status_code == 429:
            raise RateLimitError(
                f"CertSpotter rate limit exceeded (HTTP 429; remaining={rate_limit.remaining})",
                self._api_key,
                status_code=429,
                rate_limit=rate_limit,
            )
        if response.status_code != 200:
            raise ProviderAPIError(
                f"CertSpotter returned HTTP {response.status_code}: "
                f"{redact_secrets(body_text[:240], self._api_key)}",
                self._api_key,
                status_code=response.status_code,
            )

        try:
            payload = json.loads(body_text)
        except json.JSONDecodeError as exc:
            raise ProviderAPIError("CertSpotter returned invalid JSON", self._api_key) from exc
        if not isinstance(payload, list):
            raise ProviderAPIError("CertSpotter JSON root must be a list of issuances", self._api_key)

        issuances: list[CertIssuanceRecord] = []
        subdomains: set[str] = set()
        related_external: set[str] = set()
        pubkeys: set[str] = set()
        suffix = f".{clean_domain}"

        for entry in payload[:limit]:
            if not isinstance(entry, dict):
                continue
            raw_names = entry.get("dns_names") if isinstance(entry.get("dns_names"), list) else []
            normalized_names: list[str] = []
            for raw_name in raw_names:
                if not isinstance(raw_name, str) or not raw_name.strip():
                    continue
                san = raw_name.strip().lower().rstrip(".")
                normalized_names.append(san)
                clean_san = san[2:] if san.startswith("*.") else san
                if clean_san == clean_domain:
                    continue
                if clean_san.endswith(suffix):
                    subdomains.add(clean_san)
                else:
                    related_external.add(clean_san)

            issuer_obj = entry.get("issuer") if isinstance(entry.get("issuer"), dict) else {}
            pubkey = str(entry.get("pubkey_sha256")) if entry.get("pubkey_sha256") else None
            if pubkey:
                pubkeys.add(pubkey)

            issuances.append(
                CertIssuanceRecord(
                    issuance_id=str(entry.get("id") or ""),
                    cert_sha256=str(entry.get("cert_sha256")) if entry.get("cert_sha256") else None,
                    tbs_sha256=str(entry.get("tbs_sha256")) if entry.get("tbs_sha256") else None,
                    pubkey_sha256=pubkey,
                    dns_names=tuple(sorted(set(normalized_names))),
                    issuer_friendly_name=(
                        str(issuer_obj.get("friendly_name")) if issuer_obj.get("friendly_name") else None
                    ),
                    issuer_name=str(issuer_obj.get("name")) if issuer_obj.get("name") else None,
                    not_before=str(entry.get("not_before")) if entry.get("not_before") else None,
                    not_after=str(entry.get("not_after")) if entry.get("not_after") else None,
                    revoked=entry.get("revoked") if isinstance(entry.get("revoked"), bool) else None,
                )
            )

        return CertSpotterDiscoveryResult(
            provider="SSLMate CertSpotter",
            endpoint=ISSUANCES_ENDPOINT,
            domain=clean_domain,
            include_subdomains=include_subdomains,
            authenticated=self._api_key is not None,
            collected_at=utc_now_iso(),
            issuance_count=len(issuances),
            discovered_subdomains=tuple(sorted(subdomains)),
            related_external_domains=tuple(sorted(related_external)),
            unique_pubkey_hashes=tuple(sorted(pubkeys)),
            issuances=tuple(issuances),
            rate_limit=rate_limit,
            budget=self.budget.as_dict(),
            elapsed_ms=response.elapsed_ms,
            licensing_note=(
                "Underlying CT log data is public; CertSpotter Small ($0) tier is capped at "
                "100 single-host or 10 full-domain queries/hour and may change without SLA."
            ),
        )


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Standalone SSLMate CertSpotter CT & related-domain SAN discovery PoC client."
    )
    parser.add_argument("--domain", required=True, help="Target domain name (e.g. usps.com).")
    parser.add_argument(
        "--include-subdomains",
        action="store_true",
        help="Search entire subdomain tree (uses 10/hr free bucket instead of 100/hr single-host bucket).",
    )
    parser.add_argument("--limit", type=int, default=10, help="Max issuance records to parse (1..100).")
    parser.add_argument("--env-file", help="Optional path to .env file containing CERTSPOTTER_API_KEY.")
    parser.add_argument("--format", choices=("json", "summary"), default="summary")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _build_arg_parser().parse_args(argv)
    try:
        client = CertSpotterPoCClient.from_env(env_file=args.env_file, max_requests=2)
        result = client.discover_issuances(
            args.domain, include_subdomains=args.include_subdomains, limit=args.limit
        )
    except CommercialIntelError as exc:
        print(json.dumps({"status": "error", "error_kind": exc.error_kind, "message": str(exc)}, indent=2))
        return 1

    if args.format == "json":
        print(json.dumps(result.as_dict(), indent=2))
    else:
        print(
            f"[SSLMate CertSpotter] domain={result.domain} issuances={result.issuance_count} "
            f"remaining={result.rate_limit.remaining}/{result.rate_limit.limit}"
        )
        print(f"  Subdomains discovered ({len(result.discovered_subdomains)}): {list(result.discovered_subdomains[:10])}")
        print(
            f"  Related external SAN domains ({len(result.related_external_domains)}): "
            f"{list(result.related_external_domains[:10])}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
