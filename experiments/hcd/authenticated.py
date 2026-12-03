"""Bounded authenticated provider operations for PEEP-02-HCD2.

Allowlisted hosts/paths only, one attempt per request, TLS verification,
no redirects, explicit request/credit ceilings, and redacted ledgers. Secrets
come from the resolved .env via os.environ and are never logged or returned.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import socket
import time
from datetime import datetime
from email.utils import parsedate_to_datetime
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass, field
from typing import Any, Mapping

from .qualification import redact

POLICY_VERSION = "hcd2-authenticated-v1"


class ProviderBlocked(RuntimeError):
    pass


class ProviderFailure(RuntimeError):
    pass


@dataclass(frozen=True, slots=True)
class AuthOperation:
    provider: str
    operation_id: str
    host: str
    path: str
    method: str
    env_key: str
    auth_style: str          # bearer | token-header | key-header | otx-header | query-key | auth-key
    credit_cost: int
    max_requests: int
    description: str

    def as_dict(self) -> dict[str, Any]:
        return {**asdict(self), "policy_version": POLICY_VERSION}


OPERATIONS: dict[str, AuthOperation] = {
    op.operation_id: op for op in (
        AuthOperation("DNSniffer", "dnsniffer.public", "dnsniffer.com",
                      "/api/v1/domains", "GET", "", "none", 0, 79,
                      "Public keyword search; never authenticated access"),
        AuthOperation("DNSniffer", "dnsniffer.domains", "dnsniffer.com",
                      "/api/v1/domains", "GET", "DNSNIFFER_API_KEY",
                      "bearer", 0, 100, "Authenticated existing domain index; documented limit 1000"),
        AuthOperation("DNSniffer", "dnsniffer.subdomains", "dnsniffer.com",
                      "/api/v1/subdomains/search", "GET", "DNSNIFFER_API_KEY",
                      "bearer", 0, 20, "Passive CT hostname observations for a brand domain"),
        AuthOperation("DNSniffer", "dnsniffer.dns", "dnsniffer.com",
                      "/api/v1/dns/", "GET", "DNSNIFFER_API_KEY",
                      "bearer", 0, 30, "Existing monthly DNS observations; no resolution triggered"),
        AuthOperation("WhoisFreaks", "whoisfreaks.dns_history", "api.whoisfreaks.com",
                      "/v2.0/dns/historical", "GET", "WHOISFREAKS_API_KEY",
                      "query-key", 2, 15, "Existing historical DNS snapshots: 2 credits/page"),
        AuthOperation("WhoisFreaks", "whoisfreaks.reverse", "api.whoisfreaks.com",
                      "/v2.0/whois/reverse", "GET", "WHOISFREAKS_API_KEY",
                      "query-key", 5, 4, "Reverse WHOIS keyword discovery: 5 credits/page"),
        AuthOperation("WhoisFreaks", "whoisfreaks.whois", "api.whoisfreaks.com",
                      "/v2.0/whois/live", "GET", "WHOISFREAKS_API_KEY",
                      "query-key", 1, 4, "Domain registration enrichment: 1 credit/query"),
        AuthOperation("WhoisFreaks", "whoisfreaks.usage", "api.whoisfreaks.com",
                      "/v1.0/whoisapi/usage", "GET", "WHOISFREAKS_API_KEY",
                      "query-key", 0, 3, "Read-only account credit/plan verification"),
        AuthOperation("WhoisJSON", "whoisjson.whois", "whoisjson.com",
                      "/api/v1/whois", "GET", "WHOISJSON_API_KEY",
                      "token-header", 1, 20, "Normalized WHOIS/RDAP enrichment"),
        AuthOperation("OTX", "otx.indicator", "otx.alienvault.com",
                      "/api/v1/indicators/domain", "GET", "OTX_API_KEY",
                      "otx-header", 0, 15, "Existing domain indicator pulses and sections"),
        AuthOperation("OTX", "otx.search", "otx.alienvault.com",
                      "/api/v1/search/pulses", "GET", "OTX_API_KEY",
                      "otx-header", 0, 10, "Existing pulse search, no submissions"),
        AuthOperation("OTX", "otx.subscribed", "otx.alienvault.com",
                      "/api/v1/pulses/subscribed", "GET", "OTX_API_KEY",
                      "otx-header", 0, 3, "Existing subscribed pulses and indicators"),
        AuthOperation("OTX", "otx.pulse", "otx.alienvault.com",
                      "/api/v1/pulses/", "GET", "OTX_API_KEY",
                      "otx-header", 0, 15, "Existing public pulse indicators"),
        AuthOperation("Pulsedive", "pulsedive.explore", "pulsedive.com",
                      "/api/explore.php", "GET", "PULSEDIVE_API_KEY",
                      "query-key", 1, 10, "Existing indicator-database search (no scanning)"),
        AuthOperation("Pulsedive", "pulsedive.indicator", "pulsedive.com",
                      "/api/indicator.php", "GET", "PULSEDIVE_API_KEY",
                      "query-key", 1, 5, "Existing indicator evidence, no scanning"),
        AuthOperation("abuse.ch", "abusech.urlhaus", "urlhaus-api.abuse.ch",
                      "/v1/host/", "POST", "ABUSECH_AUTH_KEY",
                      "auth-key", 0, 5, "Existing malware-URL host observations"),
        AuthOperation("abuse.ch", "abusech.recent", "urlhaus-api.abuse.ch",
                      "/v1/urls/recent/limit/1000/", "GET", "ABUSECH_AUTH_KEY",
                      "auth-key", 0, 2, "Existing recent malware-distribution URL records"),
        AuthOperation("IPinfo", "ipinfo.details", "ipinfo.io",
                      "/", "GET", "IPINFO_TOKEN",
                      "bearer", 0, 10, "Passive IP network/country context"),
        AuthOperation("AbuseIPDB", "abuseipdb.check", "api.abuseipdb.com",
                      "/api/v2/check", "GET", "ABUSEIPDB_API_KEY",
                      "key-header", 1, 10, "Existing IP abuse reports"),
        AuthOperation("WhoisDS", "whoisds.snapshot", "www.whoisds.com",
                      "/whois-database/newly-registered-domains/", "GET", "",
                      "none", 0, 5, "Public domain-only ZIP snapshot; separate streaming parser"),
    )
}


@dataclass(slots=True)
class AuthLedgerEntry:
    provider: str
    operation: str
    url: str
    method: str
    status: int | None
    bytes_transferred: int
    sha256: str
    credits: int
    success: bool
    error_kind: str | None
    attempted_at: str
    response_headers: dict[str, str] = field(default_factory=dict)
    error_message: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return {**asdict(self), "url": redact(self.url)}


@dataclass(slots=True)
class AuthLedger:
    max_requests: int = 60
    max_credits: int = 50
    max_bytes: int = 150_000_000
    entries: list[AuthLedgerEntry] = field(default_factory=list)
    bytes_transferred: int = 0
    credits_consumed: int = 0
    provider_limits: dict[str, int] = field(default_factory=dict)
    blocked_until: dict[str, float] = field(default_factory=dict)
    verified_free_credits: dict[str, int] = field(default_factory=dict)
    operation_limits: dict[str, int] = field(default_factory=dict)
    whoisfreaks_credit_limit: int = 50

    @property
    def attempted(self) -> int:
        return len(self.entries)

    @property
    def successful(self) -> int:
        return sum(e.success for e in self.entries)

    def as_dict(self) -> dict[str, Any]:
        return {
            "schema": POLICY_VERSION, "attempted": self.attempted,
            "successful": self.successful, "failed": self.attempted - self.successful,
            "bytes_transferred": self.bytes_transferred,
            "credits_consumed": self.credits_consumed,
            "provider_limits": self.provider_limits,
            "blocked_until": self.blocked_until,
            "verified_free_credits": self.verified_free_credits,
            "entries": [e.as_dict() for e in self.entries],
        }


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001
        raise ProviderBlocked("redirects are not permitted")


def operation_status(operation_id: str) -> tuple[bool, str]:
    op = OPERATIONS[operation_id]
    if op.auth_style == "none":
        return True, "PUBLIC_NO_AUTHENTICATION"
    key = os.environ.get(op.env_key, "").strip()
    if not key:
        return False, "CREDENTIAL_MISSING"
    return True, "CREDENTIAL_PRESENT"


def fetch(
    operation_id: str,
    ledger: AuthLedger,
    *,
    params: Mapping[str, str] | None = None,
    form: Mapping[str, str] | None = None,
    path_suffix: str = "",
    max_bytes: int = 2_000_000,
    timeout: float = 12.0,
) -> dict[str, Any] | list[Any]:
    op = OPERATIONS[operation_id]
    if ledger.blocked_until.get(op.provider, 0) > time.time():
        raise ProviderBlocked("provider circuit open")
    intervals = {"whoisfreaks.reverse": 60, "whoisfreaks.whois": 6,
                 "whoisfreaks.dns_history": 60,
                 "whoisjson.whois": 3, "pulsedive.explore": 1,
                 "pulsedive.indicator": 1}
    prior = next((e for e in reversed(ledger.entries) if e.operation == operation_id), None)
    if prior and operation_id in intervals:
        previous = datetime.fromisoformat(prior.attempted_at.replace("Z", "+00:00")).timestamp()
        if time.time() - previous < intervals[operation_id]:
            raise ProviderBlocked("minimum request interval; defer without retry")
    if sum(e.operation == operation_id for e in ledger.entries) >= ledger.operation_limits.get(operation_id, op.max_requests):
        raise ProviderBlocked("operation request ceiling reached")
    provider_limit = ledger.provider_limits.get(op.provider)
    if provider_limit is not None and sum(
        e.provider == op.provider for e in ledger.entries
    ) >= provider_limit:
        raise ProviderBlocked("provider request ceiling reached")
    if ledger.attempted >= ledger.max_requests:
        raise ProviderBlocked("request ceiling reached")
    if ledger.bytes_transferred >= ledger.max_bytes:
        raise ProviderBlocked("transfer ceiling reached")
    if op.credit_cost > 0 and ledger.credits_consumed + op.credit_cost > ledger.max_credits:
        raise ProviderBlocked("credit ceiling reached")
    if op.provider == "WhoisFreaks" and op.credit_cost:
        available = ledger.verified_free_credits.get(op.provider, 0)
        spent = sum(e.credits for e in ledger.entries if e.provider == op.provider)
        if spent + op.credit_cost > min(ledger.whoisfreaks_credit_limit, available // 2):
            raise ProviderBlocked("verified free credit reserve unavailable")
    key = os.environ.get(op.env_key, "").strip()
    if not key and op.auth_style != "none":
        raise ProviderBlocked(f"{op.env_key} is not configured")

    query = dict(params or {})
    headers: dict[str, str] = {
        "User-Agent": "PROTEUS-HCD2-Research/1.0 (experimental; bounded source-assisted discovery)",
        "Accept": "application/json",
    }
    if op.auth_style == "bearer":
        headers["Authorization"] = f"Bearer {key}"
    elif op.auth_style == "token-header":
        headers["Authorization"] = f"TOKEN={key}"
    elif op.auth_style == "key-header":
        headers["Key"] = key
    elif op.auth_style == "otx-header":
        headers["X-OTX-API-KEY"] = key
    elif op.auth_style == "auth-key":
        headers["Auth-Key"] = key
    elif op.auth_style == "query-key":
        query["apiKey" if op.provider == "WhoisFreaks" else "key"] = key

    path = op.path + path_suffix
    suffix_patterns = {
        "dnsniffer.dns": r"[a-zA-Z0-9.-]+",
        "otx.pulse": r"[0-9a-fA-F]{24}(?:/indicators)?",
        "otx.indicator": r"/[a-zA-Z0-9.-]+/(?:general|passive_dns)",
        "ipinfo.details": r"[a-fA-F0-9:.]+/json",
    }
    if path_suffix and not re.fullmatch(suffix_patterns.get(operation_id, r"(?!)"), path_suffix):
        raise ProviderBlocked("operation path suffix not qualified")
    if not path.startswith(op.path) or ".." in path or "?" in path or "#" in path:
        raise ProviderBlocked("unsafe path")
    target = f"https://{op.host}{path}"
    if query:
        target += "?" + urllib.parse.urlencode(query)
    parsed = urllib.parse.urlsplit(target)
    if parsed.scheme != "https" or (parsed.hostname or "").lower() != op.host:
        raise ProviderBlocked("host or scheme not allowlisted")

    body: bytes | None = None
    if form is not None:
        body = urllib.parse.urlencode(form).encode("utf-8")
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    request = urllib.request.Request(target, data=body, method=op.method, headers=headers)
    opener = urllib.request.build_opener(NoRedirect)
    status: int | None = None
    payload = b""
    error_kind: str | None = None
    response_headers: dict[str, str] = {}
    error_message: str | None = None
    read_limit = min(max_bytes, ledger.max_bytes - ledger.bytes_transferred)

    def capture_headers(headers: Any) -> dict[str, str]:
        return {
            k.lower(): str(v) for k, v in headers.items()
            if k.lower() in {"retry-after", "remaining-requests"}
            or k.lower().startswith(("x-ratelimit-", "x-requests-remaining-"))
        }

    try:
        with opener.open(request, timeout=timeout) as response:
            status = response.status
            response_headers = capture_headers(response.headers)
            payload = response.read(read_limit)
            if len(payload) == read_limit:
                error_kind = "response_limit_reached"
    except urllib.error.HTTPError as exc:
        status = exc.code
        error_kind = f"http_{exc.code}"
        response_headers = capture_headers(exc.headers)
        try:
            payload = exc.read(min(read_limit, 8192))
        except OSError:
            payload = b""
        try:
            body_error = json.loads(payload)
            message = body_error.get("message") or body_error.get("error")
            error_message = redact(str(message)[:1000], {op.env_key: key}) if message else None
        except (ValueError, AttributeError):
            error_message = "non_json_error_response"
        if status in {401, 403, 429}:
            retry = response_headers.get("retry-after", "")
            try:
                until = time.time() + max(1, int(retry))
            except ValueError:
                try:
                    until = parsedate_to_datetime(retry).timestamp()
                except (ValueError, TypeError, OverflowError):
                    # Unknown quota/reset: no automatic retry in this checkpoint.
                    until = time.time() + 86400
            ledger.blocked_until[op.provider] = max(time.time() + 1, until)
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        error_kind = "dns_resolution_failed" if isinstance(
            getattr(exc, "reason", exc), socket.gaierror
        ) else type(exc).__name__
    except ProviderBlocked:
        error_kind = "redirect_blocked"
    if status is not None and not 200 <= status < 300:
        error_kind = error_kind or f"http_{status}"

    ledger.bytes_transferred += len(payload)
    value: Any = None
    if error_kind is None and payload:
        try:
            value = json.loads(payload.decode("utf-8"))
            if not isinstance(value, (dict, list)):
                error_kind = "invalid_json_shape"
        except (UnicodeDecodeError, json.JSONDecodeError):
            error_kind = "invalid_json"
    success = error_kind is None and bool(payload)
    charged = op.credit_cost if status is None or 200 <= status < 300 else 0
    ledger.credits_consumed += charged
    ledger.entries.append(AuthLedgerEntry(
        provider=op.provider, operation=op.operation_id,
        url=redact(target, {op.env_key: key}),
        method=op.method, status=status, bytes_transferred=len(payload),
        sha256=hashlib.sha256(payload).hexdigest(), credits=charged,
        success=success, error_kind=error_kind,
        attempted_at=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        response_headers=response_headers, error_message=error_message,
    ))
    if error_kind or not payload:
        raise ProviderFailure(redact(error_kind or "empty_response"))
    return value
