"""Production-capable IPinfo Lite adapter (DIE-07A).

Offline by default. This module never imports ``experiments`` and performs no
network I/O unless an owner explicitly enables it and injects/creates a live
transport. It activates no provider on import, touches no database and makes no
scoring decision.

Safety properties enforced in code:

* the only credential read is ``IPINFO_TOKEN``; a configured token alone never
  activates the adapter (``enabled=True`` and owner authorization are required);
* the only endpoint is ``https://api.ipinfo.io/lite/{canonical-public-ip}``
  (IPv4 and IPv6 literals are both allowlisted); the token is sent in an
  ``Authorization: Bearer`` header by default. Query-token mode is opt-in and
  the key-bearing URL is built locally, never stored, recorded or logged;
* strict TLS verification, bounded timeouts, a response byte cap, one attempt
  with no retry, classified errors, a bounded success cache and conservative
  per-scan / per-minute caps;
* typed results carry only IPinfo Lite fields. Lite has no city, coordinates,
  VPN/proxy/hosting/residential/abuse inference and none is invented;
* ``observed_at`` is always ``None``: collection time is never relabeled as an
  observation time. Provenance, license, attribution, cache lineage and
  freshness uncertainty travel with every result;
* cancellation is checked before transport and during response reads.

This module is additive: the owner wires the returned typed results into the
infrastructure projection; the projection itself is not modified here.
"""
from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import os
import re
import socket
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter, OrderedDict, deque
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from functools import lru_cache
from pathlib import Path
from typing import Any, Protocol

from core.identity import ValidationStatus, parse_ip_identity

POLICY_VERSION = "ipinfo-production-v1"
ADAPTER_VERSION = "1.0.0"
ENV_KEY_NAME = "IPINFO_TOKEN"
PROVIDER_ID = "ipinfo_lite"
SOURCE_ID = "ipinfo:lite"
LICENSE_REF = "ipinfo-lite-cc-by-sa-4.0"
ATTRIBUTION_NOTE = (
    "IPinfo Lite data (c) IPinfo, licensed under CC BY-SA 4.0 "
    "(https://creativecommons.org/licenses/by-sa/4.0/); source: https://ipinfo.io/."
)
FRESHNESS_UNCERTAINTY = "UNKNOWN_OBSERVATION_TIME_NO_FRESHNESS_GUARANTEE"
CACHE_FRESHNESS_UNCERTAINTY = "UNKNOWN_OBSERVATION_TIME_PLUS_CACHE_REUSE"

BASE_URL = "https://api.ipinfo.io"
ENDPOINT_PREFIX = "https://api.ipinfo.io/lite/"
MAX_REQUESTS_PER_SCAN = 20
MAX_REQUESTS_PER_MINUTE = 60
MAX_CACHE_ENTRIES = 64
MAX_RESPONSE_BYTES = 200_000
CREDENTIAL_PATH_MAX_BYTES = 64 * 1024

_KEY_LINE_RE = re.compile(r"^IPINFO_TOKEN\s*=\s*(.*)$")
_SAFE_TOKEN_RE = re.compile(r"^[A-Za-z0-9._\-]{1,512}$")
_ASN_RE = re.compile(r"^AS\d{1,10}$", re.IGNORECASE)
_CC_RE = re.compile(r"^[A-Z]{2}$")
_REDACT_RE = re.compile(
    r"(?i)(token|api[_-]?key|secret|password)(\s*=\s*|\s*:\s*)"
    r"(?!\[REDACTED\])[^\s&,'\"]+"
)

ALLOWED_FIELDS = frozenset({
    "ip", "asn", "as_name", "as_domain", "country_code", "country",
    "continent_code", "continent",
})
# Lite publishes none of these; if a future response carries them they are
# discarded and counted, never projected or inferred.
_NOT_IN_LITE = frozenset({
    "city", "region", "postal", "latitude", "longitude", "timezone", "locale",
    "privacy", "vpn", "proxy", "hosting", "residential", "abuse", "anycast",
    "cursor", "ip_version", "ip_version_int",
})


class Secret:
    """Credential holder whose ``repr``/``str`` never reveal the value."""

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
    return _REDACT_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}[REDACTED]", value)


class CredentialError(RuntimeError):
    """Credential loading failed; the message never contains a secret."""


class RequestBlocked(RuntimeError):
    """A request was refused before any transport call."""

    reason_code = "REQUEST_BLOCKED"


class ProviderDisabled(RequestBlocked):
    reason_code = "PROVIDER_DISABLED"


class InvalidAddress(RequestBlocked):
    reason_code = "INVALID_ADDRESS"


class NotRelevant(RequestBlocked):
    reason_code = "NOT_RELEVANT"


class NativeDataPreferred(RequestBlocked):
    reason_code = "NATIVE_DATA_PREFERRED"


class PolicyDenied(RequestBlocked):
    reason_code = "POLICY_DENIED"


class BudgetExceeded(RequestBlocked):
    reason_code = "REQUEST_CAP_REACHED"


class RateBudgetExceeded(BudgetExceeded):
    reason_code = "RATE_CAP_REACHED"


class LiveTransportDisabled(RequestBlocked):
    reason_code = "LIVE_TRANSPORT_DISABLED"


class Cancelled(RequestBlocked):
    reason_code = "CANCELLED"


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


class ServerError(IpinfoError):
    kind = "SERVER_ERROR"


class MalformedResponse(IpinfoError):
    kind = "MALFORMED"


class ResponseTooLarge(MalformedResponse):
    kind = "RESPONSE_TOO_LARGE"


class TimeoutErrorFromProvider(IpinfoError):
    kind = "TIMEOUT"


class TransportFailure(IpinfoError):
    kind = "TRANSPORT"


def classify_status(status: int) -> IpinfoError:
    """Map an HTTP status to a classified, key-free error (never reads a body)."""
    if status in (401, 403):
        return AuthenticationError("provider rejected the credential")
    if status == 429:
        return RateLimitError("provider rate limit reached")
    if status in (400, 404, 422):
        return InvalidRequestError("provider rejected the request")
    if 500 <= status <= 599:
        return ServerError("provider returned a server error")
    return IpinfoError("provider returned an unexpected status")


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

    def effective_seconds(self) -> float:
        # stdlib urlopen has a single socket timeout; the smallest bound wins.
        return min(self.connect, self.read, self.total)

    def as_dict(self) -> dict[str, float]:
        return {"connect": self.connect, "read": self.read, "total": self.total}


class CancellationToken:
    """Thread-safe cooperative cancellation, also observed by the transport."""

    __slots__ = ("_event",)

    def __init__(self) -> None:
        self._event = threading.Event()

    def cancel(self) -> None:
        self._event.set()

    def is_cancelled(self) -> bool:
        return self._event.is_set()

    def raise_if_cancelled(self) -> None:
        if self._event.is_set():
            raise Cancelled("operation was cancelled")


def _read_token_from_credential_path(path: str | Path) -> str:
    try:
        resolved = Path(path)
        if resolved.stat().st_size > CREDENTIAL_PATH_MAX_BYTES:
            raise CredentialError("credential path is too large")
        text = resolved.read_text(encoding="utf-8")
    except (OSError, ValueError):
        raise CredentialError("cannot read credential path") from None
    found: str | None = None
    for line in text.splitlines():
        match = _KEY_LINE_RE.match(line.strip())
        if match is not None:
            raw = match.group(1).strip().strip('"').strip("'")
            if raw:
                found = raw
    if found is None:
        raise CredentialError(f"{ENV_KEY_NAME} is not present in credential path")
    return found


def load_api_key(
    *, environ: Mapping[str, str] | None = None, credential_path: str | Path | None = None
) -> Secret:
    """Load only ``IPINFO_TOKEN``; all other keys, including DB keys, are ignored."""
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
    """Return a canonical public IPv4/IPv6 literal or reject before transport."""
    if not isinstance(address, str) or not address.strip():
        raise InvalidAddress("address must be a non-empty string")
    text = address.strip()
    if len(text) > 45 or "/" in text or "%" in text or any(ch.isspace() for ch in text):
        raise InvalidAddress("address is not a bare IP literal")
    try:
        ipaddress.ip_address(text)
    except ValueError:
        raise InvalidAddress("address is not a valid IP literal") from None
    identity = parse_ip_identity(text)
    if identity.validation is not ValidationStatus.VALID:
        raise InvalidAddress("address is not a valid IP literal")
    if identity.prohibited or not identity.collection_target_allowed:
        raise InvalidAddress("address is not a permitted public collection target")
    return identity.canonical_address or text


def build_safe_endpoint(address: str) -> str:
    """Token-free, logged-safe Lite URL for a validated canonical public IP."""
    return ENDPOINT_PREFIX + validate_public_ip(address)


def is_allowed_endpoint(url: Any, *, ip: str | None = None) -> bool:
    """Allowlist check for the Lite endpoint and IPv4/IPv6 path variants."""
    if not isinstance(url, str) or not url:
        return False
    try:
        parsed = urllib.parse.urlsplit(url)
    except ValueError:
        return False
    if parsed.scheme != "https" or parsed.hostname != "api.ipinfo.io":
        return False
    if parsed.port not in (None, 443) or parsed.username or parsed.password or parsed.fragment:
        return False
    if parsed.path.startswith("/lite/"):
        target = parsed.path[len("/lite/"):]
    else:
        return False
    if parsed.query:
        if any(key != "token" for key, _ in urllib.parse.parse_qsl(
            parsed.query, keep_blank_values=True
        )):
            return False
    try:
        canonical = validate_public_ip(target)
    except RequestBlocked:
        return False
    return ip is None or canonical == validate_public_ip(ip)


def ip_fingerprint(address: str) -> str:
    return hashlib.sha256(address.encode("utf-8")).hexdigest()


@dataclass(frozen=True, slots=True)
class TransportRequest:
    """Transport-neutral request: no credential, no key-bearing URL."""

    endpoint: str
    path: str
    ip: str
    timeout: ClientTimeout
    token_placement: str = "header"
    method: str = "GET"

    def safe_dict(self) -> dict[str, Any]:
        return {
            "endpoint": self.endpoint,
            "path": self.path,
            "ip_fingerprint": ip_fingerprint(self.ip),
            "timeout": self.timeout.as_dict(),
            "token_placement": self.token_placement,
            "method": self.method,
            "contains_secret": False,
        }


@dataclass(frozen=True, slots=True)
class TransportResponse:
    status_code: int
    body: bytes

    def safe_dict(self) -> dict[str, Any]:
        return {"status_code": self.status_code, "body_bytes": len(self.body), "contains_secret": False}


class Transport(Protocol):
    def request(self, request: TransportRequest) -> TransportResponse: ...


class NoNetworkTransport:
    """Default transport: requests are refused before a URL is built."""

    def request(self, request: TransportRequest) -> TransportResponse:
        raise LiveTransportDisabled("live transport disabled; inject a controlled transport")


class HttpTransport:
    """Opt-in stdlib transport; constructing it requires explicit enable_live.

    The token is sent as a Bearer header by default. ``token_placement="query"``
    exists for deployments where the API requires ``?token=``; in that mode the
    key-bearing URL is a local variable only and is never stored, returned,
    logged or chained into an exception.
    """

    def __init__(
        self,
        *,
        token: Secret,
        enable_live: bool,
        cancellation_token: CancellationToken | None = None,
        token_placement: str = "header",
        max_response_bytes: int = MAX_RESPONSE_BYTES,
        verify_tls: bool = True,
    ) -> None:
        if not enable_live:
            raise LiveTransportDisabled("HttpTransport requires enable_live=True")
        if not isinstance(token, Secret):
            raise CredentialError("a Secret token is required")
        if token_placement not in ("header", "query"):
            raise ValueError("token_placement must be 'header' or 'query'")
        if not verify_tls:
            raise ValueError("TLS certificate verification is required")
        if not 0 < max_response_bytes <= MAX_RESPONSE_BYTES:
            raise ValueError("max_response_bytes is outside the allowed bound")
        self._token = token
        self._cancel = cancellation_token or CancellationToken()
        self._token_placement = token_placement
        self._max_response_bytes = max_response_bytes

    def request(self, request: TransportRequest) -> TransportResponse:
        self._cancel.raise_if_cancelled()
        safe_url = build_safe_endpoint(request.ip)  # never contains the secret
        headers = {"Accept": "application/json"}
        if self._token_placement == "header":
            headers["Authorization"] = f"Bearer {self._token.reveal()}"
            url = safe_url
        else:
            # Local only. No assignment to self, no logging, no metadata field.
            url = f"{safe_url}?token={urllib.parse.quote(self._token.reveal(), safe='')}"
        outgoing = urllib.request.Request(url, headers=headers, method=request.method)
        context = ssl.create_default_context()
        context.check_hostname = True
        context.verify_mode = ssl.CERT_REQUIRED
        started = time.monotonic()
        try:
            with urllib.request.urlopen(
                outgoing, timeout=request.timeout.effective_seconds(), context=context
            ) as response:
                chunks: list[bytes] = []
                received = 0
                while True:
                    self._cancel.raise_if_cancelled()
                    chunk = response.read(min(8192, self._max_response_bytes + 1 - received))
                    if not chunk:
                        break
                    chunks.append(chunk)
                    received += len(chunk)
                    if received > self._max_response_bytes:
                        raise ResponseTooLarge("response exceeded the byte cap", ip=request.ip)
                    if (time.monotonic() - started) > request.timeout.total:
                        raise TimeoutErrorFromProvider("provider request timed out", ip=request.ip)
                status = int(response.status)
        except IpinfoError:
            raise  # already classified and sanitized
        except urllib.error.HTTPError as exc:
            # An HTTPError can echo the key-bearing URL; never read its body.
            raise classify_status(int(exc.code)) from None
        except (TimeoutError, socket.timeout):
            raise TimeoutErrorFromProvider("provider request timed out", ip=request.ip) from None
        except urllib.error.URLError:
            raise TransportFailure("provider transport failed", ip=request.ip) from None
        return TransportResponse(status, b"".join(chunks))


@dataclass(frozen=True, slots=True)
class PolicyDecision:
    allowed: bool
    reason_code: str
    conditions: tuple[str, ...] = ()
    source: str = "builtin_fail_closed"

    def as_dict(self) -> dict[str, Any]:
        return {
            "allowed": self.allowed,
            "reason_code": self.reason_code,
            "conditions": list(self.conditions),
            "source": self.source,
        }


@lru_cache(maxsize=1)
def evaluate_provider_policy(environment: str = "production") -> PolicyDecision:
    """Defensive gate through core.providers.policy; fail closed on any gap."""
    try:  # must not modify or require the policy module to exist
        from core.providers import policy as _policy
    except Exception:
        return PolicyDecision(False, "POLICY_UNAVAILABLE")
    try:
        registry = _policy.ProviderPolicyRegistry()
        env = _policy.Environment(str(environment).strip().lower())
        decision = registry.permit(
            PROVIDER_ID, _policy.Capability.IP_GEOLOCATION,
            _policy.Operation.COLLECT, environment=env,
        )
    except Exception:
        return PolicyDecision(False, "POLICY_UNAVAILABLE")
    conditions = tuple(str(condition) for condition in decision.conditions)
    return PolicyDecision(
        bool(decision.allow),
        str(getattr(decision.reason_code, "value", decision.reason_code)),
        conditions,
        source="core.providers.policy",
    )


@dataclass(frozen=True, slots=True)
class RequestDecision:
    """Typed pre-transport decision, useful for the owner's request-policy log."""

    permitted: bool
    reason_code: str
    canonical_ip: str | None = None
    policy: PolicyDecision | None = None
    dedup_hit: bool = False
    native_data_present: bool = False
    relevant: bool = True

    def as_dict(self) -> dict[str, Any]:
        return {
            "permitted": self.permitted,
            "reason_code": self.reason_code,
            "canonical_ip": self.canonical_ip,
            "policy": self.policy.as_dict() if self.policy is not None else None,
            "dedup_hit": self.dedup_hit,
            "native_data_present": self.native_data_present,
            "relevant": self.relevant,
        }


class EnrichmentStatus(str, Enum):
    COLLECTED = "collected"
    CACHE_HIT = "cache_hit"
    FAILED = "failed"


@dataclass(frozen=True, slots=True)
class IpinfoLiteRecord:
    """Normalized Lite value; unknown/forbidden fields are dropped, not inferred."""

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
    source_id: str = SOURCE_ID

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
        }


@dataclass(frozen=True, slots=True)
class IpinfoProvenance:
    """DIE-03-style lineage with explicit observation-time absence."""

    source_id: str = SOURCE_ID
    entity: str = ""
    observed_at: None = None
    collection_time: str | None = None
    provenance: str = "PROVIDER_REPORTED"
    collection_method: str = "IPINFO_LITE_API"
    scope: str = "IP_ADDRESS"
    content_fingerprint: str | None = None
    license_ref: str = LICENSE_REF
    attribution: str = ATTRIBUTION_NOTE
    freshness_uncertainty: str = FRESHNESS_UNCERTAINTY
    cache_hit: bool = False
    cache_lineage: tuple[str, ...] = ()
    policy_conditions: tuple[str, ...] = ()
    failure_reasons: tuple[str, ...] = ("NO_OBSERVATION_TIME",)
    mode: str = "controlled"  # "live" only when a live transport is used

    @property
    def is_current_observation(self) -> bool:
        return False  # Lite reports no observation time, ever

    def as_dict(self) -> dict[str, Any]:
        return {
            "source_id": self.source_id,
            "entity": self.entity,
            "observed_at": self.observed_at,
            "collection_time": self.collection_time,
            "provenance": self.provenance,
            "collection_method": self.collection_method,
            "scope": self.scope,
            "content_fingerprint": self.content_fingerprint,
            "license_ref": self.license_ref,
            "attribution": self.attribution,
            "freshness_uncertainty": self.freshness_uncertainty,
            "cache_hit": self.cache_hit,
            "cache_lineage": list(self.cache_lineage),
            "policy_conditions": list(self.policy_conditions),
            "failure_reasons": list(self.failure_reasons),
            "is_current_observation": self.is_current_observation,
            "mode": self.mode,
        }


@dataclass(frozen=True, slots=True)
class RequestMetadata:
    request_id: str
    status_code: int
    latency_ms: float
    response_bytes: int
    created_at: float
    token_placement: str
    attempts: int = 1
    error_kind: str | None = None
    policy_version: str = POLICY_VERSION

    def as_dict(self) -> dict[str, Any]:
        return {
            "request_id": self.request_id,
            "status_code": self.status_code,
            "latency_ms": round(self.latency_ms, 3),
            "response_bytes": self.response_bytes,
            "created_at": self.created_at,
            "token_placement": self.token_placement,
            "attempts": self.attempts,
            "error_kind": self.error_kind,
            "policy_version": self.policy_version,
            "contains_secret": False,
        }


@dataclass(frozen=True, slots=True)
class IpinfoEnrichmentResult:
    """Typed result the owner can wire into infrastructure projection."""

    ip: str
    status: EnrichmentStatus
    provenance: IpinfoProvenance
    request: RequestMetadata
    record: IpinfoLiteRecord | None = None
    error_kind: str | None = None
    observed_at: None = None
    decision: RequestDecision | None = None
    policy_version: str = POLICY_VERSION

    @property
    def collected(self) -> bool:
        return self.record is not None

    def as_projection_fields(self) -> dict[str, Any]:
        """Only fields the projection may use; never city/role/abuse claims."""
        if self.record is None:
            return {}
        return {
            "ip": self.record.ip,
            "asn": self.record.asn,
            "asn_org": self.record.as_name,
            "country_code": self.record.country_code,
        }

    def as_dict(self) -> dict[str, Any]:
        return {
            "ip": self.ip,
            "status": self.status.value,
            "observed_at": self.observed_at,
            "record": self.record.as_dict() if self.record is not None else None,
            "provenance": self.provenance.as_dict(),
            "request": self.request.as_dict(),
            "error_kind": self.error_kind,
            "decision": self.decision.as_dict() if self.decision is not None else None,
            "policy_version": self.policy_version,
        }


def _bounded_text(value: Any, *, limit: int) -> str | None:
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
) -> IpinfoLiteRecord:
    """Validate one controlled Lite object; no unknown field is projected."""
    if not isinstance(payload, Mapping):
        raise MalformedResponse("Lite response is not an object")
    discarded = 0
    clean: dict[str, Any] = {}
    for key, value in payload.items():
        name = str(key).lower()
        if name in _NOT_IN_LITE or name.startswith("_") or name not in ALLOWED_FIELDS:
            discarded += 1
            continue
        if isinstance(value, str) and secret is not None and secret.reveal() in value:
            raise MalformedResponse("Lite response echoes a credential")
        clean[name] = value

    returned_ip = clean.get("ip")
    if not isinstance(returned_ip, str):
        raise MalformedResponse("Lite response IP is missing or not a string")
    try:
        returned = validate_public_ip(returned_ip)
    except RequestBlocked:
        raise MalformedResponse("Lite response IP is not a permitted public literal") from None
    if returned != expected_ip:
        raise MalformedResponse("Lite response IP does not match the requested target")

    asn_raw = _bounded_text(clean.get("asn"), limit=32)
    asn: str | None = None
    if asn_raw is not None:
        if _ASN_RE.fullmatch(asn_raw):
            asn = asn_raw.upper()
        elif asn_raw.isdigit():
            asn = "AS" + asn_raw
        else:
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
    return IpinfoLiteRecord(
        collected_at=collected_at,
        discarded_fields=discarded,
        content_fingerprint=fingerprint,
        **canonical,
    )


_BLOCKERS: dict[str, type[RequestBlocked]] = {
    ProviderDisabled.reason_code: ProviderDisabled,
    InvalidAddress.reason_code: InvalidAddress,
    NotRelevant.reason_code: NotRelevant,
    NativeDataPreferred.reason_code: NativeDataPreferred,
    PolicyDenied.reason_code: PolicyDenied,
    BudgetExceeded.reason_code: BudgetExceeded,
    RateBudgetExceeded.reason_code: RateBudgetExceeded,
    LiveTransportDisabled.reason_code: LiveTransportDisabled,
    Cancelled.reason_code: Cancelled,
}


class IpinfoLiteAdapter:
    """Default-disabled, bounded adapter. Inject a transport for controlled runs."""

    def __init__(
        self,
        *,
        enabled: bool = False,
        token: Secret | None = None,
        owner_authorization: str | None = None,
        transport: Transport | None = None,
        clock: Callable[[], float] = time.time,
        enable_live_transport: bool = False,
        token_placement: str = "header",
        environment: str = "production",
        cancellation_token: CancellationToken | None = None,
        max_requests_per_scan: int = MAX_REQUESTS_PER_SCAN,
        max_requests_per_minute: int = MAX_REQUESTS_PER_MINUTE,
        max_cache_entries: int = MAX_CACHE_ENTRIES,
        max_response_bytes: int = MAX_RESPONSE_BYTES,
        prefer_native_data: bool = True,
    ) -> None:
        if not isinstance(enabled, bool):
            raise ValueError("enabled must be a boolean")
        if token is not None and not isinstance(token, Secret):
            raise CredentialError("token must be loaded with load_api_key()")
        if token_placement not in ("header", "query"):
            raise ValueError("token_placement must be 'header' or 'query'")
        for name, value, upper in (
            ("max_requests_per_scan", max_requests_per_scan, MAX_REQUESTS_PER_SCAN),
            ("max_requests_per_minute", max_requests_per_minute, MAX_REQUESTS_PER_MINUTE),
            ("max_cache_entries", max_cache_entries, MAX_CACHE_ENTRIES),
        ):
            if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= upper:
                raise ValueError(f"{name} is outside its owner-approved bound")
        if not 0 < max_response_bytes <= MAX_RESPONSE_BYTES:
            raise ValueError("max_response_bytes is outside the allowed bound")

        self._cancel = cancellation_token or CancellationToken()
        if transport is not None:
            self._transport = transport
        elif enable_live_transport:
            if not enabled or token is None or not (
                isinstance(owner_authorization, str) and owner_authorization.strip()
            ):
                raise LiveTransportDisabled(
                    "live transport requires enabled=True, a token and owner authorization"
                )
            self._transport = HttpTransport(
                token=token, enable_live=True, cancellation_token=self._cancel,
                token_placement=token_placement, max_response_bytes=max_response_bytes,
            )
        else:
            self._transport = NoNetworkTransport()

        self._enabled = enabled
        self._token = token
        self._owner_authorization = owner_authorization
        self._clock = clock
        self._timeout = ClientTimeout()
        self._environment = environment
        self._policy = evaluate_provider_policy(environment)
        self._max_scan = max_requests_per_scan
        self._minute_cap = max_requests_per_minute
        self._max_cache_entries = max_cache_entries
        self._max_response_bytes = max_response_bytes
        self._prefer_native = prefer_native_data
        self._token_placement = token_placement
        self._used = 0
        self._window: deque[float] = deque()
        self._cache: OrderedDict[str, IpinfoEnrichmentResult] = OrderedDict()
        self._errors: Counter[str] = Counter()

    def __repr__(self) -> str:
        return (
            f"IpinfoLiteAdapter(enabled={self._enabled}, "
            f"requests={self._used}/{self._max_scan}, token=***REDACTED***)"
        )

    @property
    def enabled(self) -> bool:
        return self._enabled

    def cancel(self) -> None:
        """Cooperatively cancel pending and in-flight work."""
        self._cancel.cancel()

    def evaluate(
        self,
        address: str,
        *,
        relevant: bool = True,
        native_data_present: bool = False,
    ) -> RequestDecision:
        """Pre-transport decision; never opens a socket or reads a credential."""
        ip = validate_public_ip(address)  # raises InvalidAddress before transport
        if self._cancel.is_cancelled():
            return RequestDecision(False, Cancelled.reason_code, ip, relevant=relevant)
        if not self._enabled or not (
            isinstance(self._owner_authorization, str) and self._owner_authorization.strip()
        ):
            return RequestDecision(False, ProviderDisabled.reason_code, ip, relevant=relevant)
        if not relevant:
            return RequestDecision(False, NotRelevant.reason_code, ip, relevant=False)
        if native_data_present and self._prefer_native:
            return RequestDecision(
                False, NativeDataPreferred.reason_code, ip,
                native_data_present=True, relevant=relevant,
            )
        if not self._policy.allowed:
            return RequestDecision(False, PolicyDenied.reason_code, ip, self._policy, relevant=relevant)
        if isinstance(self._transport, NoNetworkTransport):
            return RequestDecision(
                False, LiveTransportDisabled.reason_code, ip, self._policy, relevant=relevant
            )
        dedup = ip in self._cache
        if not dedup and self._used >= self._max_scan:
            return RequestDecision(False, BudgetExceeded.reason_code, ip, self._policy, relevant=relevant)
        return RequestDecision(
            True, "ALLOWED", ip, self._policy, dedup_hit=dedup, relevant=relevant
        )

    def _enforce(self, decision: RequestDecision) -> None:
        if decision.permitted:
            return
        blocker = _BLOCKERS.get(decision.reason_code, RequestBlocked)
        message = decision.reason_code.replace("_", " ").lower()
        if blocker is PolicyDenied:
            message = f"policy denied: {decision.policy.reason_code if decision.policy else 'unknown'}"
        raise blocker(sanitize_text(message))

    def _prune_window(self, now: float) -> None:
        while self._window and now - self._window[0] >= 60.0:
            self._window.popleft()

    def _failed_result(
        self,
        ip: str,
        error: IpinfoError,
        *,
        status: int,
        latency_ms: float,
        response_bytes: int,
        started: float,
    ) -> IpinfoEnrichmentResult:
        self._errors[error.kind] += 1
        collected = datetime.fromtimestamp(started, timezone.utc).isoformat()
        provenance = IpinfoProvenance(
            entity=ip,
            collection_time=collected,
            content_fingerprint=None,
            failure_reasons=("NO_OBSERVATION_TIME", f"FAILURE_{error.kind}"),
            cache_lineage=(f"attempted@{collected}",),
            policy_conditions=self._policy.conditions,
            mode="live" if isinstance(self._transport, HttpTransport) else "controlled",
        )
        metadata = RequestMetadata(
            request_id=f"ipinfo-{self._used:04d}-{ip_fingerprint(ip)[:8]}",
            status_code=status, latency_ms=latency_ms, response_bytes=response_bytes,
            created_at=started, token_placement=self._token_placement,
            error_kind=error.kind,
        )
        return IpinfoEnrichmentResult(
            ip=ip, status=EnrichmentStatus.FAILED, provenance=provenance,
            request=metadata, error_kind=error.kind,
        )

    def fetch(
        self,
        address: str,
        *,
        relevant: bool = True,
        native_data_present: bool = False,
    ) -> IpinfoEnrichmentResult:
        """One bounded fetch; invalid inputs and blocked requests raise before I/O."""
        decision = self.evaluate(
            address, relevant=relevant, native_data_present=native_data_present
        )
        self._enforce(decision)
        ip = decision.canonical_ip or validate_public_ip(address)
        if decision.dedup_hit:
            cached = self._cache[ip]
            self._cache.move_to_end(ip)
            reuse_at = datetime.fromtimestamp(self._clock(), timezone.utc).isoformat()
            provenance = IpinfoProvenance(
                source_id=cached.provenance.source_id,
                entity=ip,
                collection_time=cached.provenance.collection_time,
                provenance=cached.provenance.provenance,
                collection_method=cached.provenance.collection_method,
                scope=cached.provenance.scope,
                content_fingerprint=cached.provenance.content_fingerprint,
                license_ref=cached.provenance.license_ref,
                attribution=cached.provenance.attribution,
                freshness_uncertainty=CACHE_FRESHNESS_UNCERTAINTY,
                cache_hit=True,
                cache_lineage=cached.provenance.cache_lineage + (f"cache_reuse@{reuse_at}",),
                policy_conditions=self._policy.conditions,
                mode=cached.provenance.mode,
            )
            return IpinfoEnrichmentResult(
                ip=ip, status=EnrichmentStatus.CACHE_HIT, provenance=provenance,
                request=cached.request, record=cached.record, decision=decision,
            )

        self._cancel.raise_if_cancelled()
        now = self._clock()
        self._prune_window(now)
        if len(self._window) >= self._minute_cap:
            raise RateBudgetExceeded("per-minute request cap reached")
        self._window.append(now)
        self._used += 1
        started = self._clock()
        request = TransportRequest(
            endpoint="lite", path=f"/lite/{ip}", ip=ip, timeout=self._timeout,
            token_placement=self._token_placement,
        )
        try:
            response = self._transport.request(request)
        except IpinfoError as exc:
            ended = self._clock()
            return self._failed_result(
                ip, exc, status=0, latency_ms=(ended - started) * 1000,
                response_bytes=0, started=started,
            )
        except Cancelled:
            raise
        except (TimeoutError, socket.timeout):
            ended = self._clock()
            return self._failed_result(
                ip, TimeoutErrorFromProvider("provider request timed out", ip=ip),
                status=0, latency_ms=(ended - started) * 1000,
                response_bytes=0, started=started,
            )
        except urllib.error.URLError:
            ended = self._clock()
            return self._failed_result(
                ip, TransportFailure("provider transport failed", ip=ip),
                status=0, latency_ms=(ended - started) * 1000,
                response_bytes=0, started=started,
            )
        ended = self._clock()
        latency_ms = (ended - started) * 1000
        response_bytes = len(response.body)
        if response_bytes > self._max_response_bytes:
            return self._failed_result(
                ip, ResponseTooLarge("response exceeded the byte cap", ip=ip),
                status=response.status_code, latency_ms=latency_ms,
                response_bytes=response_bytes, started=started,
            )
        if response.status_code != 200:
            return self._failed_result(
                ip, classify_status(response.status_code), status=response.status_code,
                latency_ms=latency_ms, response_bytes=response_bytes, started=started,
            )
        try:
            payload = json.loads(response.body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return self._failed_result(
                ip, MalformedResponse("response is not valid JSON", ip=ip),
                status=response.status_code, latency_ms=latency_ms,
                response_bytes=response_bytes, started=started,
            )
        collected_at = datetime.fromtimestamp(started, timezone.utc).isoformat()
        try:
            record = validate_lite_payload(
                payload, expected_ip=ip, collected_at=collected_at, secret=self._token,
            )
        except IpinfoError as exc:
            return self._failed_result(
                ip, exc, status=response.status_code, latency_ms=latency_ms,
                response_bytes=response_bytes, started=started,
            )
        except RequestBlocked:
            return self._failed_result(
                ip, MalformedResponse("Lite value failed validation", ip=ip),
                status=response.status_code, latency_ms=latency_ms,
                response_bytes=response_bytes, started=started,
            )
        provenance = IpinfoProvenance(
            entity=ip, collection_time=collected_at,
            content_fingerprint=record.content_fingerprint,
            cache_lineage=(f"collected@{collected_at}",),
            policy_conditions=self._policy.conditions,
            mode="live" if isinstance(self._transport, HttpTransport) else "controlled",
        )
        metadata = RequestMetadata(
            request_id=f"ipinfo-{self._used:04d}-{ip_fingerprint(ip)[:8]}",
            status_code=response.status_code, latency_ms=latency_ms,
            response_bytes=response_bytes, created_at=started,
            token_placement=self._token_placement,
        )
        result = IpinfoEnrichmentResult(
            ip=ip, status=EnrichmentStatus.COLLECTED, provenance=provenance,
            request=metadata, record=record, decision=decision,
        )
        self._cache[ip] = result
        self._cache.move_to_end(ip)
        while len(self._cache) > self._max_cache_entries:
            self._cache.popitem(last=False)
        return result

    def safe_report(self) -> dict[str, Any]:
        """Auditable state with no credential, key-bearing URL or raw body."""
        return {
            "adapter_version": ADAPTER_VERSION,
            "policy_version": POLICY_VERSION,
            "enabled": self._enabled,
            "default_disabled": True,
            "token": "***REDACTED***",
            "token_fingerprint": self._token.fingerprint() if self._token is not None else None,
            "provider_id": PROVIDER_ID,
            "environment": self._environment,
            "policy": self._policy.as_dict(),
            "requests_used": self._used,
            "request_cap": self._max_scan,
            "rate_cap_per_minute": self._minute_cap,
            "cache_entries": len(self._cache),
            "cache_cap": self._max_cache_entries,
            "error_counts": dict(sorted(self._errors.items())),
            "cancelled": self._cancel.is_cancelled(),
            "contains_secret": False,
        }


__all__ = [
    "POLICY_VERSION", "ADAPTER_VERSION", "ENV_KEY_NAME", "PROVIDER_ID", "SOURCE_ID",
    "LICENSE_REF", "ATTRIBUTION_NOTE", "FRESHNESS_UNCERTAINTY",
    "CACHE_FRESHNESS_UNCERTAINTY", "BASE_URL", "ENDPOINT_PREFIX",
    "MAX_REQUESTS_PER_SCAN", "MAX_REQUESTS_PER_MINUTE", "MAX_CACHE_ENTRIES",
    "MAX_RESPONSE_BYTES", "ALLOWED_FIELDS", "Secret", "sanitize_text",
    "CredentialError", "RequestBlocked", "ProviderDisabled", "InvalidAddress",
    "NotRelevant", "NativeDataPreferred", "PolicyDenied", "BudgetExceeded",
    "RateBudgetExceeded", "LiveTransportDisabled", "Cancelled", "IpinfoError",
    "AuthenticationError", "RateLimitError", "InvalidRequestError", "ServerError",
    "MalformedResponse", "ResponseTooLarge", "TimeoutErrorFromProvider",
    "TransportFailure", "classify_status", "ClientTimeout", "CancellationToken",
    "load_api_key", "validate_public_ip", "build_safe_endpoint",
    "is_allowed_endpoint", "ip_fingerprint", "TransportRequest", "TransportResponse",
    "Transport", "NoNetworkTransport", "HttpTransport", "PolicyDecision",
    "RequestDecision", "evaluate_provider_policy", "EnrichmentStatus",
    "IpinfoLiteRecord", "IpinfoProvenance", "RequestMetadata",
    "IpinfoEnrichmentResult", "validate_lite_payload", "IpinfoLiteAdapter",
]
