"""Bounded experimental IPinfo Lite client (DIE-05B-R).

Safety properties enforced in code, not only documented:

* the only credential read is ``IPINFO_TOKEN`` (env or explicit .env path);
  other keys, including database credentials, are never parsed or used;
* only the official Lite endpoint ``GET https://api.ipinfo.io/lite/{ip}?token=...``
  is allowlisted; the path segment is a validated public IP literal only;
* a global cap of 30 requests per run, with dedup before any transport call;
* no live network by default: an injected transport or an explicit
  ``enable_live=True`` plus owner authorization is required;
* strict TLS, timeouts, response-size cap, schema validation, one attempt only
  (never a retry), classified errors and sanitized metadata;
* the token is never placed in a request object, report, exception or log;
* no city / VPN / proxy field exists in Lite and none is inferred.

Nothing here is imported by production code. Tests inject a deterministic
transport and cannot open a socket or load a credential.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import socket
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Protocol

from core.identity import ValidationStatus, parse_ip_identity

from . import (
    ATTRIBUTION_NOTE,
    COST_USD_PER_REQUEST,
    LICENSE_REF,
    MAX_REQUESTS_PER_RUN,
    POLICY_VERSION,
    PRODUCTION_EQUIVALENT,
)

BASE_URL = "https://api.ipinfo.io"
ENV_KEY_NAME = "IPINFO_TOKEN"
CREDENTIAL_PATH_MAX_BYTES = 64 * 1024
MAX_PAYLOAD_BYTES = 200_000
_KEY_LINE_RE = re.compile(r"^IPINFO_TOKEN\s*=\s*(.*)$")
_SAFE_TOKEN_RE = re.compile(r"^[A-Za-z0-9._\-]{1,512}$")
_ASN_RE = re.compile(r"^AS\d{1,10}$", re.IGNORECASE)
_CC_RE = re.compile(r"^[A-Z]{2}$")
_ALLOWED_FIELDS = frozenset({
    "ip", "asn", "as_name", "as_domain", "country_code", "country",
    "continent_code", "continent",
})
# Lite publishes no city, VPN, proxy or privacy fields. If a future response
# carries them they are discarded and counted, never projected.
_NOT_IN_LITE = frozenset({
    "city", "region", "postal", "latitude", "longitude", "privacy", "anycast",
    "vpn", "proxy", "hosting", "timezone", "locale", "cursor", "ip_version",
})


class Secret:
    """A credential holder whose repr/str never reveal the wrapped value."""

    __slots__ = ("_value",)

    def __init__(self, value: str) -> None:
        if not isinstance(value, str) or not value:
            raise ValueError("secret value must be a non-empty string")
        self._value = value

    def reveal(self) -> str:
        """Explicit, auditable disclosure; never called by repr/str/logging."""
        return self._value

    def fingerprint(self) -> str:
        return hashlib.sha256(self._value.encode("utf-8")).hexdigest()[:12]

    def __repr__(self) -> str:
        return "Secret('***REDACTED***')"

    def __str__(self) -> str:
        return "***REDACTED***"

    def __eq__(self, other: object) -> bool:
        return isinstance(other, Secret) and hmac.compare_digest(self._value, other._value)

    def __hash__(self) -> int:
        return hash(self.fingerprint())


def sanitize_text(text: Any, secret: Secret | None = None) -> str:
    """Redact a known secret and credential-shaped query substrings."""
    value = "" if text is None else str(text)
    if secret is not None:
        value = value.replace(secret.reveal(), "[REDACTED]")
    value = re.sub(
        r"(?i)(token|api[_-]?key|secret|password)(\s*=\s*|\s*:\s*)"
        r"(?!\[REDACTED\])[^\s&,'\"]+",
        lambda m: f"{m.group(1)}{m.group(2)}[REDACTED]",
        value,
    )
    return value


class CredentialError(RuntimeError):
    """Credential loading failed; the message never contains a secret."""


class RequestBlocked(RuntimeError):
    """A request was refused before transport."""


class InvalidAddress(RequestBlocked):
    """The value is not a permitted public IP collection target."""


class BudgetExceeded(RequestBlocked):
    """The owner-approved 30-request cap would be exceeded."""


class LiveTransportDisabled(RequestBlocked):
    """Live transport is opt-in and requires explicit owner authorization."""


class IpinfoError(RuntimeError):
    """Classified provider error. Messages are sanitized, never key-bearing."""

    kind = "PROVIDER_ERROR"

    def __init__(self, message: str, *, ip: str = "") -> None:
        self.ip = ip
        super().__init__(sanitize_text(message))


class AuthenticationError(IpinfoError):
    kind = "AUTH"


class RateLimitError(IpinfoError):
    kind = "RATE_LIMIT"


class InvalidRequestError(IpinfoError):
    kind = "INVALID_REQUEST"


class MalformedResponse(IpinfoError):
    kind = "MALFORMED"


class ResponseTooLarge(MalformedResponse):
    kind = "RESPONSE_TOO_LARGE"


class TimeoutErrorFromProvider(IpinfoError):
    kind = "TIMEOUT"


class TransportFailure(IpinfoError):
    kind = "TRANSPORT"


@dataclass(frozen=True, slots=True)
class ClientTimeout:
    connect: float = 3.0
    read: float = 5.0
    total: float = 10.0

    def __post_init__(self) -> None:
        for name in ("connect", "read", "total"):
            value = getattr(self, name)
            if not isinstance(value, (int, float)) or isinstance(value, bool):
                raise ValueError(f"{name} must be a number")
            if not 0 < value <= 60:
                raise ValueError(f"{name} must be between 0 and 60 seconds")

    def as_dict(self) -> dict[str, float]:
        return {"connect": self.connect, "read": self.read, "total": self.total}


def _read_token_from_credential_path(path: str | Path) -> str:
    """Parse only IPINFO_TOKEN from an explicitly supplied .env path."""
    try:
        resolved = Path(path)
        if resolved.stat().st_size > CREDENTIAL_PATH_MAX_BYTES:
            raise CredentialError("credential path is too large")
        text = resolved.read_text(encoding="utf-8")
    except (OSError, ValueError) as exc:
        raise CredentialError(f"cannot read credential path: {type(exc).__name__}") from None
    found: str | None = None
    for line in text.splitlines():
        match = _KEY_LINE_RE.match(line.strip())
        if match is None:
            continue  # every other key, including DB credentials, is ignored
        raw = match.group(1).strip().strip('"').strip("'")
        if raw:
            found = raw
    if found is None:
        raise CredentialError(f"{ENV_KEY_NAME} is not present in credential path")
    return found


def load_api_key(
    *, environ: Mapping[str, str] | None = None, credential_path: str | Path | None = None
) -> Secret:
    """Load only IPINFO_TOKEN from the environment or an explicit .env path."""
    env = os.environ if environ is None else environ
    value = (
        _read_token_from_credential_path(credential_path)
        if credential_path is not None else env.get(ENV_KEY_NAME)
    )
    if value is None or not str(value).strip():
        raise CredentialError(f"{ENV_KEY_NAME} is not set")
    raw = str(value).strip()
    if not _SAFE_TOKEN_RE.fullmatch(raw):
        raise CredentialError(f"{ENV_KEY_NAME} has an unsupported shape")
    return Secret(raw)


def validate_public_ip(address: Any) -> str:
    """Return the canonical public IPv4/IPv6 literal or reject before transport."""
    if not isinstance(address, str) or not address.strip():
        raise InvalidAddress("address must be a non-empty string")
    text = address.strip()
    if len(text) > 45 or "/" in text or "%" in text or ":" in text and "." in text:
        raise InvalidAddress("address is not a bare IP literal")
    identity = parse_ip_identity(text)
    if identity.validation is not ValidationStatus.VALID:
        raise InvalidAddress("address is not a valid IP literal")
    if identity.prohibited or not identity.collection_target_allowed:
        raise InvalidAddress("address is not a permitted public collection target")
    return identity.canonical_address or text


def ip_fingerprint(address: str) -> str:
    return hashlib.sha256(address.encode("utf-8")).hexdigest()


@dataclass(frozen=True, slots=True)
class TransportRequest:
    """Transport-neutral request. Contains no credential or key-bearing URL."""

    endpoint: str
    path: str
    ip: str
    timeout: ClientTimeout
    method: str = "GET"

    def safe_dict(self) -> dict[str, Any]:
        return {
            "endpoint": self.endpoint,
            "path": self.path,
            "ip_fingerprint": ip_fingerprint(self.ip),
            "timeout": self.timeout.as_dict(),
            "method": self.method,
            "contains_secret": False,
        }


@dataclass(frozen=True, slots=True)
class TransportResponse:
    status_code: int
    body: bytes
    headers: Mapping[str, str] | None = None

    def safe_dict(self) -> dict[str, Any]:
        return {
            "status_code": self.status_code,
            "body_bytes": len(self.body),
            "contains_secret": False,
        }


class Transport(Protocol):
    def request(self, request: TransportRequest) -> TransportResponse: ...


class NoNetworkTransport:
    """Default transport: any live request is blocked before a URL is built."""

    def request(self, request: TransportRequest) -> TransportResponse:
        raise LiveTransportDisabled("live transport disabled; inject a replay/fake transport")


class HttpTransport:
    """Opt-in stdlib transport. Constructing it requires explicit enable_live."""

    def __init__(
        self,
        *,
        token: Secret,
        enable_live: bool,
        base_url: str = BASE_URL,
        verify_tls: bool = True,
    ) -> None:
        if not enable_live:
            raise LiveTransportDisabled("HttpTransport requires enable_live=True")
        if base_url != BASE_URL or not base_url.startswith("https://"):
            raise ValueError("base URL is not the allowlisted HTTPS endpoint")
        if not verify_tls:
            raise ValueError("TLS certificate verification is required")
        self._token = token

    def request(self, request: TransportRequest) -> TransportResponse:
        context = ssl.create_default_context()
        context.check_hostname = True
        context.verify_mode = ssl.CERT_REQUIRED
        encoded = urllib.parse.quote(self._token.reveal(), safe="")
        url = f"{BASE_URL}{request.path}?token={encoded}"
        outgoing = urllib.request.Request(
            url, headers={"Accept": "application/json"}, method=request.method
        )
        try:
            with urllib.request.urlopen(
                outgoing, timeout=request.timeout.total, context=context
            ) as response:
                body = response.read(MAX_PAYLOAD_BYTES + 1)
                headers = {str(k).lower(): str(v) for k, v in response.headers.items()}
                status = int(response.status)
        except (TimeoutError, socket.timeout) as exc:
            reason = getattr(exc, "reason", None)
            if isinstance(reason, (TimeoutError, socket.timeout)) or isinstance(
                exc, (TimeoutError, socket.timeout)
            ):
                raise TimeoutErrorFromProvider("provider request timed out") from None
            raise TransportFailure("provider transport failed") from None
        except urllib.error.HTTPError as exc:
            # HTTPError bodies can echo the key-bearing URL; never read them.
            raise TransportFailure(f"provider returned HTTP {int(exc.code)}") from None
        except urllib.error.URLError:
            raise TransportFailure("provider transport failed") from None
        return TransportResponse(status, body, headers)


@dataclass(frozen=True, slots=True)
class LiteRecord:
    """Normalized, sanitized IPinfo Lite value. No city/VPN/proxy claim."""

    ip: str
    asn: str | None
    as_name: str | None
    as_domain: str | None
    country_code: str | None
    country: str | None
    continent_code: str | None
    continent: str | None
    collected_at: str
    discarded_fields: int
    content_fingerprint: str
    license_ref: str = LICENSE_REF
    attribution: str = ATTRIBUTION_NOTE
    source_id: str = "ipinfo:lite"

    def as_dict(self) -> dict[str, Any]:
        return {
            "ip": self.ip,
            "asn": self.asn,
            "as_name": self.as_name,
            "as_domain": self.as_domain,
            "country_code": self.country_code,
            "country": self.country,
            "continent_code": self.continent_code,
            "continent": self.continent,
            "collected_at": self.collected_at,
            "discarded_fields": self.discarded_fields,
            "content_fingerprint": self.content_fingerprint,
            "license_ref": self.license_ref,
            "attribution": self.attribution,
            "source_id": self.source_id,
            "city": None,
            "vpn": None,
            "proxy": None,
        }


@dataclass(frozen=True, slots=True)
class ProvenanceRecord:
    """DIE-03-style lineage. Lite has no observation timestamp; this is explicit."""

    source_id: str
    entity: str
    observation_time: None = None
    collection_time: str | None = None
    provenance: str = "PROVIDER_REPORTED"
    scope: str = "IP_ADDRESS"
    content_fingerprint: str | None = None
    failure_reasons: tuple[str, ...] = ("NO_OBSERVATION_TIME",)
    license_ref: str = LICENSE_REF
    attribution: str = ATTRIBUTION_NOTE
    mode: str = "live"
    production_equivalent: bool = PRODUCTION_EQUIVALENT

    @property
    def is_current_observation(self) -> bool:
        return not self.failure_reasons

    def as_dict(self) -> dict[str, Any]:
        return {
            "source_id": self.source_id,
            "entity": self.entity,
            "observation_time": self.observation_time,
            "collection_time": self.collection_time,
            "provenance": self.provenance,
            "scope": self.scope,
            "content_fingerprint": self.content_fingerprint,
            "failure_reasons": list(self.failure_reasons),
            "is_current_observation": self.is_current_observation,
            "license_ref": self.license_ref,
            "attribution": self.attribution,
            "mode": self.mode,
            "production_equivalent": self.production_equivalent,
        }


@dataclass(frozen=True, slots=True)
class RequestMetadata:
    request_id: str
    endpoint: str
    ip_fingerprint: str
    status_code: int
    latency_ms: float
    response_bytes: int
    created_at: float
    cost_usd: float = COST_USD_PER_REQUEST
    attempts: int = 1
    error_kind: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "request_id": self.request_id,
            "endpoint": self.endpoint,
            "ip_fingerprint": self.ip_fingerprint,
            "status_code": self.status_code,
            "latency_ms": round(self.latency_ms, 3),
            "response_bytes": self.response_bytes,
            "created_at": self.created_at,
            "cost_usd": self.cost_usd,
            "attempts": self.attempts,
            "error_kind": self.error_kind,
            "policy_version": POLICY_VERSION,
            "contains_secret": False,
        }


@dataclass(frozen=True, slots=True)
class FetchResult:
    record: LiteRecord | None
    provenance: ProvenanceRecord
    metadata: RequestMetadata
    dedup_hit: bool = False

    def as_dict(self) -> dict[str, Any]:
        return {
            "record": self.record.as_dict() if self.record is not None else None,
            "provenance": self.provenance.as_dict(),
            "metadata": self.metadata.as_dict(),
            "dedup_hit": self.dedup_hit,
        }


def _bounded_text(value: Any, *, limit: int = 256) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise MalformedResponse("a Lite field is not a string")
    text = value.strip()
    if not text:
        return None
    if len(text) > limit:
        raise MalformedResponse("a Lite field exceeds its bound")
    return text


def validate_lite_payload(
    payload: Any,
    *,
    expected_ip: str,
    collected_at: str,
    secret: Secret | None = None,
) -> LiteRecord:
    """Validate one controlled Lite response object; unknown fields are dropped."""
    if not isinstance(payload, Mapping):
        raise MalformedResponse("Lite response is not an object")
    discarded = 0
    clean: dict[str, Any] = {}
    for key, value in payload.items():
        name = str(key).lower()
        if name in _NOT_IN_LITE or name.startswith("_") or name not in _ALLOWED_FIELDS:
            discarded += 1
            continue
        if isinstance(value, str) and secret is not None and secret.reveal() in value:
            raise MalformedResponse("Lite response echoes a credential")
        clean[name] = value

    returned_ip = clean.get("ip")
    if not isinstance(returned_ip, str) or validate_public_ip(returned_ip) != expected_ip:
        raise MalformedResponse("Lite response IP does not match the requested target")

    asn_raw = _bounded_text(clean.get("asn"), limit=32)
    asn: str | None = None
    if asn_raw is not None:
        asn = asn_raw.upper() if _ASN_RE.fullmatch(asn_raw) else (
            "AS" + asn_raw if asn_raw.isdigit() else None
        )
        if asn is None:
            raise MalformedResponse("Lite ASN field has an unsupported shape")

    country_code = _bounded_text(clean.get("country_code"), limit=2)
    if country_code is not None:
        country_code = country_code.upper()
        if not _CC_RE.fullmatch(country_code):
            raise MalformedResponse("Lite country_code is not two letters")
    continent_code = _bounded_text(clean.get("continent_code"), limit=2)
    if continent_code is not None:
        continent_code = continent_code.upper()
        if not _CC_RE.fullmatch(continent_code):
            raise MalformedResponse("Lite continent_code is not two letters")

    canonical = {
        "ip": expected_ip,
        "asn": asn,
        "as_name": _bounded_text(clean.get("as_name"), limit=256),
        "as_domain": _bounded_text(clean.get("as_domain"), limit=256),
        "country_code": country_code,
        "country": _bounded_text(clean.get("country"), limit=128),
        "continent_code": continent_code,
        "continent": _bounded_text(clean.get("continent"), limit=128),
    }
    fingerprint = hashlib.sha256(
        json.dumps(canonical, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    return LiteRecord(
        collected_at=collected_at,
        discarded_fields=discarded,
        content_fingerprint=fingerprint,
        **canonical,
    )


class IpinfoClient:
    """Offline-by-default, bounded client. Inject a transport for tests/replay."""

    def __init__(
        self,
        *,
        token: Secret | None = None,
        transport: Transport | None = None,
        clock: Callable[[], float] = time.time,
        owner_authorization: str | None = None,
        max_requests: int = MAX_REQUESTS_PER_RUN,
        max_response_bytes: int = MAX_PAYLOAD_BYTES,
        enable_live_transport: bool = False,
    ) -> None:
        if isinstance(max_requests, bool) or not isinstance(max_requests, int) or not 1 <= max_requests <= MAX_REQUESTS_PER_RUN:
            raise ValueError("max_requests is outside the owner-approved bound")
        if not 0 < max_response_bytes <= MAX_PAYLOAD_BYTES:
            raise ValueError("max_response_bytes is outside the experimental bound")
        if transport is not None:
            self._transport = transport
        elif enable_live_transport:
            if token is None or not isinstance(owner_authorization, str) or not owner_authorization.strip():
                raise LiveTransportDisabled("live transport requires a token and owner authorization")
            self._transport = HttpTransport(token=token, enable_live=True)
        else:
            self._transport = NoNetworkTransport()
        self._token = token
        self._clock = clock
        self._timeout = ClientTimeout()
        self._max_response_bytes = max_response_bytes
        self._max_requests = max_requests
        self._used = 0
        self._seen: dict[str, FetchResult] = {}
        self._errors: dict[str, int] = {}
        self.last_provenance: ProvenanceRecord | None = None

    def __repr__(self) -> str:
        return f"IpinfoClient(requests={self._used}/{self._max_requests}, token=***REDACTED***)"

    def _safe_report(self) -> dict[str, Any]:
        return {
            "policy_version": POLICY_VERSION,
            "production_equivalent": PRODUCTION_EQUIVALENT,
            "token": "***REDACTED***",
            "requests_used": self._used,
            "request_cap": self._max_requests,
            "deduplicated_targets": len(self._seen),
            "error_counts": dict(sorted(self._errors.items())),
        }

    def _fail(
        self, ip: str, error: IpinfoError, *, status: int, latency_ms: float,
        response_bytes: int, started: float,
    ) -> FetchResult:
        self._errors[error.kind] = self._errors.get(error.kind, 0) + 1
        provenance = ProvenanceRecord(
            source_id="ipinfo:lite", entity=ip, collection_time=None,
            failure_reasons=("NO_OBSERVATION_TIME", f"FAILURE_{error.kind}"),
            mode="live" if isinstance(self._transport, HttpTransport) else "replay",
        )
        self.last_provenance = provenance
        metadata = RequestMetadata(
            request_id=f"ipinfo-{self._used:04d}-{ip_fingerprint(ip)[:8]}",
            endpoint="lite", ip_fingerprint=ip_fingerprint(ip),
            status_code=status, latency_ms=latency_ms, response_bytes=response_bytes,
            created_at=started, attempts=1, error_kind=error.kind,
        )
        return FetchResult(None, provenance, metadata)

    def _classify(self, status: int) -> IpinfoError:
        if status in (401, 403):
            return AuthenticationError("provider rejected the credential")
        if status == 429:
            return RateLimitError("provider rate limit reached")
        if status in (400, 404, 422):
            return InvalidRequestError("provider rejected the request")
        if 500 <= status <= 599:
            return IpinfoError("provider returned a server error")
        return IpinfoError("provider returned an unexpected status")

    def fetch(self, address: str) -> FetchResult:
        """Fetch one public IP; one attempt, never a retry, cap enforced."""
        ip = validate_public_ip(address)  # may raise InvalidAddress before transport
        if ip in self._seen:
            return FetchResult(
                self._seen[ip].record, self._seen[ip].provenance,
                self._seen[ip].metadata, dedup_hit=True,
            )
        if self._used >= self._max_requests:
            raise BudgetExceeded("owner-approved request cap reached")
        if isinstance(self._transport, NoNetworkTransport):
            raise LiveTransportDisabled("live transport disabled; inject a replay/fake transport")

        self._used += 1
        started = self._clock()
        request = TransportRequest(
            endpoint="lite", path=f"/lite/{ip}", ip=ip, timeout=self._timeout,
        )
        try:
            response = self._transport.request(request)
        except IpinfoError as exc:
            now = self._clock()
            return self._fail(ip, exc, status=0, latency_ms=(now - started) * 1000,
                              response_bytes=0, started=started)
        except (TimeoutError, socket.timeout):
            now = self._clock()
            return self._fail(ip, TimeoutErrorFromProvider("provider request timed out", ip=ip),
                              status=0, latency_ms=(now - started) * 1000,
                              response_bytes=0, started=started)
        except urllib.error.URLError:
            now = self._clock()
            return self._fail(ip, TransportFailure("provider transport failed", ip=ip),
                              status=0, latency_ms=(now - started) * 1000,
                              response_bytes=0, started=started)
        now = self._clock()
        latency_ms = (now - started) * 1000
        response_bytes = len(response.body)
        if response_bytes > self._max_response_bytes:
            return self._fail(ip, ResponseTooLarge("response exceeded the byte cap", ip=ip),
                              status=response.status_code, latency_ms=latency_ms,
                              response_bytes=response_bytes, started=started)
        if response.status_code != 200:
            return self._fail(ip, self._classify(response.status_code),
                              status=response.status_code, latency_ms=latency_ms,
                              response_bytes=response_bytes, started=started)
        try:
            payload = json.loads(response.body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return self._fail(ip, MalformedResponse("response is not valid JSON", ip=ip),
                              status=response.status_code, latency_ms=latency_ms,
                              response_bytes=response_bytes, started=started)
        collected_at = datetime.fromtimestamp(started, timezone.utc).isoformat()
        try:
            record = validate_lite_payload(
                payload, expected_ip=ip, collected_at=collected_at, secret=self._token,
            )
        except IpinfoError as exc:
            return self._fail(ip, exc, status=response.status_code, latency_ms=latency_ms,
                              response_bytes=response_bytes, started=started)
        except (RequestBlocked, ValueError):
            return self._fail(ip, MalformedResponse("Lite value failed validation", ip=ip),
                              status=response.status_code, latency_ms=latency_ms,
                              response_bytes=response_bytes, started=started)
        provenance = ProvenanceRecord(
            source_id="ipinfo:lite", entity=ip, collection_time=record.collected_at,
            content_fingerprint=record.content_fingerprint,
            mode="live" if isinstance(self._transport, HttpTransport) else "replay",
        )
        self.last_provenance = provenance
        metadata = RequestMetadata(
            request_id=f"ipinfo-{self._used:04d}-{ip_fingerprint(ip)[:8]}",
            endpoint="lite", ip_fingerprint=ip_fingerprint(ip),
            status_code=response.status_code, latency_ms=latency_ms,
            response_bytes=response_bytes, created_at=started, attempts=1,
        )
        result = FetchResult(record, provenance, metadata)
        self._seen[ip] = result
        return result

    def safe_report(self) -> dict[str, Any]:
        """Auditable state with no credential, key-bearing URL or raw body."""
        return self._safe_report()


__all__ = [
    "POLICY_VERSION", "PRODUCTION_EQUIVALENT", "BASE_URL", "ENV_KEY_NAME",
    "MAX_REQUESTS_PER_RUN", "MAX_PAYLOAD_BYTES", "LICENSE_REF", "ATTRIBUTION_NOTE",
    "Secret", "sanitize_text", "CredentialError", "RequestBlocked", "InvalidAddress",
    "BudgetExceeded", "LiveTransportDisabled", "IpinfoError", "AuthenticationError",
    "RateLimitError", "InvalidRequestError", "MalformedResponse", "ResponseTooLarge",
    "TimeoutErrorFromProvider", "TransportFailure", "ClientTimeout", "load_api_key",
    "validate_public_ip", "ip_fingerprint", "TransportRequest", "TransportResponse",
    "Transport", "NoNetworkTransport", "HttpTransport", "LiteRecord",
    "ProvenanceRecord", "RequestMetadata", "FetchResult", "validate_lite_payload",
    "IpinfoClient",
]
