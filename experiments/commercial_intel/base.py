"""Shared security, redaction, rate-limit, and HTTPS transport primitives.

Safety guarantees enforced across all standalone PoC clients:
1. API keys are wrapped in :class:`Secret` and never exposed in ``repr``, ``str``,
   logs, tracebacks, or serialized outputs.
2. Only allowlisted HTTPS hosts and path prefixes are contacted; HTTP redirects
   are rejected so Authorization/API-Key headers can never leak cross-origin.
3. Every client instance enforces a strict per-run request ceiling (default 5)
   with single-attempt execution (zero automatic retries).
4. HTTP 401/403, 402, 429, 4xx/5xx, timeouts, and oversized payloads are mapped
   to structured, credential-redacted exception types.
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
import hashlib
import hmac
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import ssl
import time
from typing import Any, Protocol
import urllib.error
import urllib.parse
import urllib.request

DEFAULT_TIMEOUT_SECONDS = 12.0
MAX_RESPONSE_BYTES = 1_048_576  # 1 MiB ceiling per response
MAX_ENV_FILE_BYTES = 65_536
DEFAULT_MAX_REQUESTS = 5
USER_AGENT = "PROTEUS-CommercialIntel-PoC/1.0 (+https://github.com/developerilahe/PROTEUS)"

_BEARER_RE = re.compile(r"(?i)(bearer\s+)[^\s,'\";&]+")
_HEADER_SECRET_RE = re.compile(
    r"(?i)\b(api[-_]?key|argus[-_]?api[-_]?key|x[-_]?api[-_]?key|x[-_]?otx[-_]?api[-_]?key|"
    r"authorization|token|secret|password)\b(\s*[:=]\s*)(?!\[REDACTED\])[^\s,'\";&]+"
)
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")
_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?)+$"
)
_KEYWORD_RE = re.compile(r"^[A-Za-z0-9.\-_]{2,64}$")


class Secret:
    """Opaque credential wrapper that never prints or serializes its raw value."""

    __slots__ = ("_value",)

    def __init__(self, value: str) -> None:
        cleaned = value.strip() if isinstance(value, str) else ""
        if not cleaned:
            raise ConfigurationError("API credential value must be a non-empty string")
        self._value = cleaned

    def reveal(self) -> str:
        """Explicitly disclose the raw credential solely for outbound auth headers."""
        return self._value

    def fingerprint(self) -> str:
        """Non-reversible 12-hex-char SHA-256 prefix for audit correlation."""
        return hashlib.sha256(self._value.encode("utf-8")).hexdigest()[:12]

    def __repr__(self) -> str:
        return "Secret('***REDACTED***')"

    def __str__(self) -> str:
        return "***REDACTED***"

    def __eq__(self, other: object) -> bool:
        return isinstance(other, Secret) and hmac.compare_digest(self._value, other._value)

    def __hash__(self) -> int:
        return hash(self.fingerprint())


def redact_secrets(text: object, *secrets: Secret | None, redact_emails: bool = False) -> str:
    """Remove known secret values, token patterns, and optional emails from text."""
    rendered = "" if text is None else str(text)
    for item in secrets:
        if item is not None:
            raw = item.reveal()
            if raw:
                rendered = rendered.replace(raw, "[REDACTED]")
                rendered = rendered.replace(urllib.parse.quote(raw, safe=""), "[REDACTED]")
    rendered = _BEARER_RE.sub(r"\1[REDACTED]", rendered)
    rendered = _HEADER_SECRET_RE.sub(r"\1\2[REDACTED]", rendered)
    if redact_emails:
        rendered = _EMAIL_RE.sub("[REDACTED_EMAIL]", rendered)
    return rendered


class CommercialIntelError(RuntimeError):
    """Base error for standalone commercial intelligence PoC clients."""

    error_kind = "COMMERCIAL_INTEL_ERROR"

    def __init__(self, message: str, *secrets: Secret | None) -> None:
        super().__init__(redact_secrets(message, *secrets))


class ConfigurationError(CommercialIntelError):
    """Invalid input parameter, missing required key, or disallowed endpoint/IP."""

    error_kind = "CONFIGURATION_ERROR"


class AuthenticationError(CommercialIntelError):
    """HTTP 401/403 or provider-reported invalid/missing API credential."""

    error_kind = "AUTHENTICATION_ERROR"

    def __init__(self, message: str, *secrets: Secret | None, status_code: int | None = None) -> None:
        self.status_code = status_code
        super().__init__(message, *secrets)


class QuotaExceededError(CommercialIntelError):
    """Endpoint requires a paid plan, exhausted credits, or exceeded local budget."""

    error_kind = "QUOTA_EXCEEDED"


@dataclass(frozen=True, slots=True)
class RateLimitInfo:
    """Normalized rate-limit telemetry extracted from provider HTTP headers."""

    limit: int | None = None
    remaining: int | None = None
    reset: str | None = None
    retry_after_seconds: int | None = None
    window: str | None = None
    scope: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


class RateLimitError(CommercialIntelError):
    """HTTP 429 (or provider-specific throttling status) with rate-limit metadata."""

    error_kind = "RATE_LIMIT_ERROR"

    def __init__(
        self,
        message: str,
        *secrets: Secret | None,
        status_code: int = 429,
        rate_limit: RateLimitInfo | None = None,
    ) -> None:
        self.status_code = status_code
        self.rate_limit = rate_limit or RateLimitInfo()
        super().__init__(message, *secrets)


class ProviderTimeoutError(CommercialIntelError):
    """Network connect or read timeout while waiting for provider response."""

    error_kind = "TIMEOUT_ERROR"


class ProviderAPIError(CommercialIntelError):
    """Non-200 HTTP response, malformed JSON, or unexpected payload structure."""

    error_kind = "PROVIDER_API_ERROR"

    def __init__(self, message: str, *secrets: Secret | None, status_code: int | None = None) -> None:
        self.status_code = status_code
        super().__init__(message, *secrets)


def load_env_secret(
    env_var: str,
    *,
    environ: Mapping[str, str] | None = None,
    env_file: str | Path | None = None,
    required: bool = False,
) -> Secret | None:
    """Load a single named API credential from ``environ`` or an explicit ``.env`` file.

    Unrelated keys in ``env_file`` are ignored and never injected into ``os.environ``.
    """
    if not re.fullmatch(r"[A-Z][A-Z0-9_]{1,63}", env_var):
        raise ConfigurationError(f"Invalid environment variable name: {env_var!r}")

    source_env = os.environ if environ is None else environ
    raw_val = source_env.get(env_var)
    if (raw_val is None or not str(raw_val).strip()) and env_file is not None:
        path = Path(env_file)
        try:
            if path.stat().st_size > MAX_ENV_FILE_BYTES:
                raise ConfigurationError("Environment file exceeds 64 KiB safety limit")
            lines = path.read_text(encoding="utf-8").splitlines()
        except OSError as exc:
            raise ConfigurationError(f"Cannot read environment file: {type(exc).__name__}") from None
        pattern = re.compile(rf"^(?:export\s+)?{re.escape(env_var)}\s*=\s*(.*)$")
        for line in lines:
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            match = pattern.match(stripped)
            if match:
                candidate = match.group(1).strip().strip('"').strip("'")
                if candidate:
                    raw_val = candidate

    cleaned = str(raw_val).strip() if raw_val is not None else ""
    placeholders = {"", "replace-me", "your-api-key-here", "changeme", "none"}
    if cleaned.lower() in placeholders or cleaned.lower().startswith("your-"):
        if required:
            raise ConfigurationError(
                f"Required API credential {env_var} is not configured. "
                f"Set {env_var} in your environment or .env file."
            )
        return None
    return Secret(cleaned)


def validate_domain(domain: str) -> str:
    """Validate and normalize an ASCII/IDNA domain name."""
    if not isinstance(domain, str) or not domain.strip():
        raise ConfigurationError("Domain must be a non-empty string")
    candidate = domain.strip().lower().rstrip(".")
    try:
        ascii_domain = candidate.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ConfigurationError(f"Invalid internationalized domain {domain!r}") from exc
    if not _DOMAIN_RE.fullmatch(ascii_domain):
        raise ConfigurationError(f"Invalid domain syntax: {domain!r}")
    return ascii_domain


def validate_keyword(keyword: str) -> str:
    """Validate a brand/domain discovery search keyword."""
    if not isinstance(keyword, str) or not keyword.strip():
        raise ConfigurationError("Keyword must be a non-empty string")
    cleaned = keyword.strip().lower()
    if not _KEYWORD_RE.fullmatch(cleaned):
        raise ConfigurationError(
            "Keyword must be 2..64 ASCII letters, digits, dots, hyphens, or underscores"
        )
    return cleaned


def validate_public_ip(ip_text: str) -> str:
    """Validate a globally routable public IPv4 or IPv6 address."""
    if not isinstance(ip_text, str) or not ip_text.strip():
        raise ConfigurationError("IP address must be a non-empty string")
    try:
        addr = ipaddress.ip_address(ip_text.strip())
    except ValueError as exc:
        raise ConfigurationError(f"Invalid IP address: {ip_text!r}") from exc
    if (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    ):
        raise ConfigurationError(
            f"IP address {addr} is non-public; refusing external intelligence lookup"
        )
    return str(addr)


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def ms_timestamp_to_iso(value: object) -> str | None:
    """Convert positive epoch-millisecond timestamps to UTC ISO-8601 strings."""
    if isinstance(value, bool) or not isinstance(value, (int, float)) or value <= 0:
        return None
    try:
        return datetime.fromtimestamp(value / 1000.0, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (OSError, OverflowError, ValueError):
        return None


def _parse_int(value: str | None) -> int | None:
    if value is None:
        return None
    text = value.strip()
    if text.isdigit():
        return int(text)
    return None


def extract_rate_limit(headers: Mapping[str, str]) -> RateLimitInfo:
    """Extract normalized rate-limit fields across urlscan, CertSpotter, GreyNoise, etc."""
    lowered = {k.lower(): v for k, v in headers.items()}
    limit = _parse_int(
        lowered.get("x-rate-limit-limit")
        or lowered.get("x-ratelimit-limit")
        or lowered.get("x-ratelimit-allowed-requests")
    )
    remaining = _parse_int(
        lowered.get("x-rate-limit-remaining")
        or lowered.get("x-ratelimit-remaining")
        or lowered.get("x-ratelimit-remaining-requests")
    )
    retry_after = _parse_int(
        lowered.get("retry-after") or lowered.get("x-rate-limit-reset-after")
    )
    reset = (
        lowered.get("x-rate-limit-reset")
        or lowered.get("x-ratelimit-reset")
        or lowered.get("x-ratelimit-remaining-time")
    )
    return RateLimitInfo(
        limit=limit,
        remaining=remaining,
        reset=reset,
        retry_after_seconds=retry_after,
        window=lowered.get("x-rate-limit-window"),
        scope=lowered.get("x-rate-limit-scope"),
    )


@dataclass(frozen=True, slots=True)
class HttpRequestSpec:
    url: str
    method: str = "GET"
    headers: Mapping[str, str] = field(default_factory=dict)
    timeout: float = DEFAULT_TIMEOUT_SECONDS


@dataclass(frozen=True, slots=True)
class HttpResponseData:
    status_code: int
    body: bytes
    headers: Mapping[str, str]
    elapsed_ms: float


class HttpTransport(Protocol):
    def send(self, spec: HttpRequestSpec) -> HttpResponseData: ...


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001
        raise ProviderAPIError(f"HTTP {code} redirect refused by security policy", status_code=code)


def _build_ssl_context() -> ssl.SSLContext:
    """Create a strict TLS context using certifi's Mozilla CA bundle when installed."""
    cafile: str | None = None
    try:
        import certifi  # type: ignore[import-not-found]

        cafile = certifi.where()
    except ImportError:
        cafile = None
    ctx = ssl.create_default_context(cafile=cafile)
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx


class SafeHttpsTransport:
    """Allowlisted, no-redirect, byte-capped stdlib HTTPS transport."""

    def __init__(
        self,
        *,
        allowed_hosts: frozenset[str],
        allowed_path_prefixes: tuple[str, ...],
        max_response_bytes: int = MAX_RESPONSE_BYTES,
    ) -> None:
        self._allowed_hosts = frozenset(h.lower() for h in allowed_hosts)
        self._allowed_prefixes = allowed_path_prefixes
        self._max_bytes = max_response_bytes
        self._ssl_context = _build_ssl_context()

    def validate_url(self, url: str) -> None:
        parsed = urllib.parse.urlsplit(url)
        if parsed.scheme != "https":
            raise ConfigurationError("Only HTTPS URLs are permitted")
        if parsed.username or parsed.password:
            raise ConfigurationError("Embedded URL credentials are prohibited")
        host = (parsed.hostname or "").lower()
        if host not in self._allowed_hosts:
            raise ConfigurationError(f"Host {host!r} is not on the provider allowlist")
        if not any(parsed.path == p or parsed.path.startswith(p) for p in self._allowed_prefixes):
            raise ConfigurationError(f"Path {parsed.path!r} is not on the provider allowlist")
        lowered_query = parsed.query.lower()
        for forbidden in ("apikey=", "api_key=", "token=", "password=", "secret="):
            if forbidden in lowered_query:
                raise ConfigurationError("Passing API credentials in URL query parameters is prohibited")

    def send(self, spec: HttpRequestSpec) -> HttpResponseData:
        self.validate_url(spec.url)
        if spec.method != "GET":
            raise ConfigurationError("Only read-only HTTP GET requests are permitted in PoC clients")
        req_headers = {
            "User-Agent": USER_AGENT,
            "Accept": "application/json",
        }
        req_headers.update(spec.headers)
        request = urllib.request.Request(spec.url, headers=req_headers, method="GET")
        opener = urllib.request.build_opener(
            urllib.request.HTTPSHandler(context=self._ssl_context),
            _NoRedirectHandler,
        )
        started = time.perf_counter()
        try:
            with opener.open(request, timeout=spec.timeout) as resp:
                body = resp.read(self._max_bytes + 1)
                headers = {str(k).lower(): str(v) for k, v in resp.headers.items()}
                status = int(resp.status)
        except urllib.error.HTTPError as exc:
            elapsed = round((time.perf_counter() - started) * 1000.0, 2)
            try:
                err_body = exc.read(min(self._max_bytes, 65_536)) if exc.fp else b""
            finally:
                exc.close()
            err_headers = {str(k).lower(): str(v) for k, v in (exc.headers.items() if exc.headers else ())}
            return HttpResponseData(
                status_code=int(exc.code),
                body=err_body,
                headers=err_headers,
                elapsed_ms=elapsed,
            )
        except CommercialIntelError:
            raise
        except (TimeoutError, socket.timeout) as exc:
            raise ProviderTimeoutError(f"Provider request timed out after {spec.timeout}s") from exc
        except urllib.error.URLError as exc:
            if isinstance(getattr(exc, "reason", None), (TimeoutError, socket.timeout)):
                raise ProviderTimeoutError(f"Provider request timed out after {spec.timeout}s") from exc
            raise ProviderAPIError(f"HTTPS transport error: {type(exc.reason).__name__}") from exc
        except OSError as exc:
            raise ProviderAPIError(f"Network I/O error: {type(exc).__name__}") from exc

        elapsed = round((time.perf_counter() - started) * 1000.0, 2)
        if len(body) > self._max_bytes:
            raise ProviderAPIError(f"Response exceeded {self._max_bytes}-byte safety cap")
        return HttpResponseData(status_code=status, body=body, headers=headers, elapsed_ms=elapsed)


class RequestBudget:
    """Tracks controlled request consumption within a single PoC session."""

    def __init__(self, max_requests: int = DEFAULT_MAX_REQUESTS) -> None:
        if isinstance(max_requests, bool) or not isinstance(max_requests, int) or not 1 <= max_requests <= 25:
            raise ConfigurationError("max_requests must be an integer between 1 and 25")
        self.max_requests = max_requests
        self.consumed = 0

    @property
    def remaining(self) -> int:
        return max(0, self.max_requests - self.consumed)

    def consume_one(self) -> None:
        if self.consumed >= self.max_requests:
            raise QuotaExceededError(
                f"Controlled PoC request ceiling ({self.max_requests}) reached; stopping to protect quota"
            )
        self.consumed += 1

    def as_dict(self) -> dict[str, int]:
        return {
            "max_requests": self.max_requests,
            "consumed_requests": self.consumed,
            "remaining_requests": self.remaining,
        }
