"""Bounded experimental DNSniffer client (DIE-05B-R).

Safety properties, all enforced in code:

* the only credential read is ``DNSNIFFER_API_KEY`` from an explicitly injected
  path (or env); no other .env value is parsed, printed or retained;
* the credential is sent only as an ``Authorization: Bearer`` header, never in
  a URL query string or a log record;
* endpoints are allowlisted with an explicit request cost, so an unknown
  endpoint is blocked before any transport is called;
* a hard ceiling of 30 real requests per run, one attempt only, no retries;
* opt-in live transport with TLS verification, strict timeouts and a byte cap;
* schema validation, classified errors, bounded cursor pagination, dedup and a
  bounded TTL cache that never hides accounting;
* nothing here is imported by production code.

The module is deliberately self-contained (schema, ledger and provenance
helpers live here) so it does not depend on files outside this package.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Protocol

POLICY_VERSION = "dnsniffer-experimental-client-v1"
PRODUCTION_EQUIVALENT = False
THREAT_VERDICT = "NO_THREAT_VERDICT"
BASE_URL = "https://dnsniffer.com/api/v1"
ENV_KEY_NAME = "DNSNIFFER_API_KEY"

CREDENTIAL_PATH_MAX_BYTES = 64 * 1024
MAX_REQUESTS_PER_RUN = 30          # owner ceiling: never exceeded
MAX_PERMITTED_SNAPSHOT_ROWS = 10_000  # one licensed $0 snapshot allowance
PERMITTED_SNAPSHOTS = 1
MAX_PAYLOAD_BYTES = 1_000_000
MAX_RECORDS_PER_PAGE = 1_000
MAX_STRING_CHARS = 512
MAX_NESTING_DEPTH = 8
MAX_PAGES = 10
MAX_PER_PAGE = 1_000
DEFAULT_PER_PAGE = 100
CACHE_MAX_ENTRIES = 64
CACHE_TTL_SECONDS = 300.0

_KEY_LINE_RE = re.compile(r"^DNSNIFFER_API_KEY\s*=\s*(.*)$")
_SAFE_VALUE_RE = re.compile(r"^[A-Za-z0-9._~*\-]{1,253}$")
_PATH_TOKEN_RE = re.compile(r"^[A-Za-z0-9._\-]{1,253}$")
_NUMERIC_ID_RE = re.compile(r"^[0-9]{1,18}$")
_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9.\-]{0,251}[A-Za-z0-9])?$"
)
_BEARER_RE = re.compile(r"(?i)bearer\s+[A-Za-z0-9._\-]+")
_SECRET_QUERY_RE = re.compile(
    r"(?i)(api[_-]?key|token|secret|password|authorization)"
    r"(\s*=\s*|\s*:\s*)(?!\[REDACTED\])(?![Bb]earer\b)[^\s&,'\"]+(?=[&,'\"\s]|$)"
)
_RECORD_CONTAINERS = ("data", "results", "domains", "subdomains", "items", "records")
_NAME_KEYS = ("fqdn", "name", "domain", "hostname", "host")
_TIME_KEYS = (
    "first_seen", "last_seen", "cert_last_seen", "cert_first_seen",
    "cert_valid_from", "cert_expires_at", "in_zone_file_at",
    "dns_last_ok_at", "created_at", "notified_at", "checked_at",
)
_DROP_KEYS = frozenset({
    "api_key", "apikey", "api-key", "key", "token", "access_token",
    "authorization", "secret", "client_secret", "password", "passwd",
    "download_url", "email", "phone", "registrant", "session", "sessionid",
})


class CredentialError(RuntimeError):
    """Credential loading failed; the message never contains a secret value."""


class EndpointError(RuntimeError):
    """Endpoint policy failure (blocked before any request)."""


class EndpointBlocked(EndpointError):
    """Endpoint is unknown or its path/cost is not on the allowlist."""


class RequestBlocked(RuntimeError):
    """A request was refused before transport."""


class InvalidParameter(RequestBlocked):
    """Parameter is not allowlisted or is malformed."""


class InvalidPagination(RequestBlocked):
    """Page/cursor/limit is outside the bounded range."""


class RequestCapReached(RequestBlocked):
    """The owner ceiling of 30 real requests was reached."""


class PaginationTruncated(RuntimeError):
    """A bounded run hit its page cap and must not be reported as complete."""


class LiveTransportDisabled(RequestBlocked):
    """Live transport is opt-in; tests/replay must inject a transport."""


class DnsnifferError(RuntimeError):
    """Classified provider error. Messages are sanitized, never key-bearing."""

    kind = "PROVIDER_ERROR"

    def __init__(self, message: str, *, endpoint: str = "", page: int = 1) -> None:
        self.endpoint = endpoint
        self.page = page
        super().__init__(sanitize_text(message))


class AuthenticationError(DnsnifferError):
    kind = "AUTH"


class RateLimitError(DnsnifferError):
    kind = "RATE_LIMIT"


class ServiceUnavailableError(DnsnifferError):
    kind = "UNAVAILABLE"


class MalformedResponse(DnsnifferError):
    kind = "MALFORMED"


class ResponseTooLarge(MalformedResponse):
    pass


class TimeoutErrorFromProvider(DnsnifferError):
    kind = "TIMEOUT"


class TransportFailure(DnsnifferError):
    kind = "TRANSPORT"


class SchemaValidationError(ValueError):
    """A response did not satisfy the experimental response schema."""

    def __init__(self, reasons: Sequence[str]) -> None:
        self.reasons = tuple(reasons)
        super().__init__("response failed schema validation: " + ", ".join(self.reasons))


class Secret:
    """Credential holder whose repr/str never reveal the wrapped value."""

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
    """Redact a known secret and credential-shaped substrings from text."""
    value = "" if text is None else str(text)
    value = _BEARER_RE.sub("Bearer [REDACTED]", value)
    if secret is not None:
        value = value.replace(secret.reveal(), "[REDACTED]")
    return _SECRET_QUERY_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}[REDACTED]", value)


def sanitize_payload(
    payload: Any, *, depth: int = 0, discarded: list[str] | None = None
) -> tuple[Any, int]:
    """Return a copy with credentials/URLs/oversized values removed."""
    counter = discarded if discarded is not None else []
    if depth > MAX_NESTING_DEPTH:
        counter.append("nesting_depth")
        return "[DISCARDED]", len(counter)
    if isinstance(payload, Mapping):
        clean: dict[str, Any] = {}
        for key, value in payload.items():
            lowered = str(key).lower()
            if lowered in _DROP_KEYS or str(key).startswith("_"):
                counter.append(lowered)
                continue
            clean[str(key)] = sanitize_payload(value, depth=depth + 1, discarded=counter)[0]
        return clean, len(counter)
    if isinstance(payload, (list, tuple)):
        return [sanitize_payload(item, depth=depth + 1, discarded=counter)[0] for item in payload], len(counter)
    if isinstance(payload, str):
        if len(payload) > MAX_STRING_CHARS:
            counter.append("long_string")
            return payload[:MAX_STRING_CHARS], len(counter)
        return payload, len(counter)
    if isinstance(payload, (int, float, bool)) or payload is None:
        return payload, len(counter)
    counter.append(type(payload).__name__)
    return "[DISCARDED]", len(counter)


def _bounded_int(value: Any, *, minimum: int, maximum: int) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int) or not minimum <= value <= maximum:
        return None
    return value


@dataclass(frozen=True, slots=True)
class ValidatedPage:
    endpoint: str
    page: int
    records: tuple[dict[str, Any], ...]
    count: int | None
    has_more: bool
    next_cursor: str | None
    discarded_fields: int
    single: bool = False

    def as_dict(self) -> dict[str, Any]:
        return {
            "endpoint": self.endpoint,
            "page": self.page,
            "records": [dict(record) for record in self.records],
            "count": self.count,
            "has_more": self.has_more,
            "next_cursor": self.next_cursor,
            "discarded_fields": self.discarded_fields,
            "single": self.single,
        }


def validate_response(
    endpoint: str, payload: Any, *, page: int, max_records: int = MAX_RECORDS_PER_PAGE
) -> ValidatedPage:
    """Validate one sanitized response object; fail closed on malformed rows."""
    reasons: list[str] = []
    if not isinstance(payload, Mapping):
        raise SchemaValidationError(("PAYLOAD_NOT_OBJECT",))
    clean, discarded = sanitize_payload(payload)
    assert isinstance(clean, dict)

    if "error" in clean:
        raise SchemaValidationError(("PROVIDER_ERROR_OBJECT",))

    raw_data = clean.get("data")
    single = isinstance(raw_data, Mapping)
    if single:
        container = [raw_data]
    elif isinstance(raw_data, list):
        container = raw_data
    elif raw_data is None and isinstance(clean.get("results"), list):
        container = clean["results"]
    else:
        reasons.append("NO_DATA_CONTAINER")
        container = []
    if len(container) > max_records:
        reasons.append("TOO_MANY_RECORDS")
        container = container[:max_records]

    records: list[dict[str, Any]] = []
    for index, item in enumerate(container):
        if not isinstance(item, Mapping):
            reasons.append(f"RECORD_{index}_NOT_OBJECT")
            continue
        name = ""
        for key in _NAME_KEYS:
            value = item.get(key)
            if isinstance(value, str) and value.strip():
                name = value.strip().lower().rstrip(".")
                break
        if not name or len(name) > 253 or not _DOMAIN_RE.fullmatch(name):
            reasons.append(f"RECORD_{index}_INVALID_DOMAIN")
            continue
        record = dict(item)
        record["_canonical_name"] = name
        records.append(record)

    meta = clean.get("meta")
    meta = meta if isinstance(meta, Mapping) else {}
    count = _bounded_int(meta.get("count"), minimum=0, maximum=10_000_000)
    if "count" in meta and count is None:
        reasons.append("INVALID_COUNT")
    has_more = meta.get("has_more") is True
    cursor = meta.get("next_cursor")
    next_cursor: str | None = None
    if cursor is not None:
        if not isinstance(cursor, str) or not cursor or len(cursor) > 256:
            reasons.append("INVALID_NEXT_CURSOR")
        else:
            next_cursor = cursor
    if reasons:
        raise SchemaValidationError(tuple(reasons))
    return ValidatedPage(
        endpoint=endpoint, page=page, records=tuple(records), count=count,
        has_more=has_more, next_cursor=next_cursor, discarded_fields=discarded,
        single=single,
    )


def observation_times(record: Mapping[str, Any]) -> tuple[str | None, str | None]:
    """Return (observation_time, last_seen) from fields genuinely supplied."""
    first = record.get("first_seen") or record.get("cert_first_seen")
    last = record.get("last_seen") or record.get("cert_last_seen")
    observed = first or last or record.get("in_zone_file_at") or record.get("dns_last_ok_at")
    return (
        str(observed) if isinstance(observed, str) and observed else None,
        str(last) if isinstance(last, str) and last else None,
    )


def _parse_timestamp(value: str | None) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


_ALLOWED_PROVENANCE = frozenset({"PROVIDER_REPORTED", "DIRECT_OBSERVATION", "INFERRED", "UNKNOWN"})
_ALLOWED_SCOPE = frozenset({"DOMAIN", "HOST", "ZONE", "URL", "WILDCARD", "UNKNOWN"})


def provenance_failure_reasons(
    *, source_id: str, entity: str, observation_time: str | None,
    collection_time: str | None, provenance: str, scope: str, outcome: str = "SUCCESS",
) -> tuple[str, ...]:
    reasons: list[str] = []
    if not source_id or not source_id.strip():
        reasons.append("NO_TRACEABLE_SOURCE")
    if not entity or not entity.strip():
        reasons.append("NO_ENTITY")
    if observation_time is None:
        reasons.append("NO_OBSERVATION_TIME")
    elif _parse_timestamp(observation_time) is None:
        reasons.append("INVALID_OBSERVATION_TIME")
    if collection_time is None:
        reasons.append("NO_COLLECTION_TIME")
    elif _parse_timestamp(collection_time) is None:
        reasons.append("INVALID_COLLECTION_TIME")
    if provenance not in _ALLOWED_PROVENANCE:
        reasons.append("UNKNOWN_PROVENANCE")
    if scope not in _ALLOWED_SCOPE:
        reasons.append("UNKNOWN_SCOPE")
    if scope not in ("DOMAIN", "HOST", "ZONE"):
        reasons.append("SCOPE_NOT_DOMAIN")
    if outcome.upper() not in ("SUCCESS", "SUCCESS_WITH_VALUE"):
        reasons.append("FAILED_OUTCOME")
    return tuple(reasons)


@dataclass(frozen=True, slots=True)
class ProvenanceRecord:
    """DIE-03-compatible non-production evidence metadata for one observation."""

    source_id: str
    entity: str
    observation_time: str | None
    collection_time: str | None
    provenance: str = "PROVIDER_REPORTED"
    scope: str = "DOMAIN"
    source_record_id: str | None = None
    content_fingerprint: str | None = None
    failure_reasons: tuple[str, ...] = ()
    endpoint: str = ""
    mode: str = "replay"
    production_equivalent: bool = PRODUCTION_EQUIVALENT
    policy_version: str = POLICY_VERSION
    threat_verdict: str = THREAT_VERDICT

    @property
    def is_admissible(self) -> bool:
        return not self.failure_reasons

    def as_dict(self) -> dict[str, Any]:
        return {
            "source_id": self.source_id,
            "entity": self.entity,
            "observation_time": self.observation_time,
            "collection_time": self.collection_time,
            "provenance": self.provenance,
            "scope": self.scope,
            "source_record_id": self.source_record_id,
            "content_fingerprint": self.content_fingerprint,
            "failure_reasons": list(self.failure_reasons),
            "endpoint": self.endpoint,
            "mode": self.mode,
            "production_equivalent": self.production_equivalent,
            "policy_version": self.policy_version,
            "threat_verdict": self.threat_verdict,
            "is_admissible": self.is_admissible,
        }


def make_provenance(
    *, source_id: str, entity: str, observation_time: str | None,
    collection_time: str | None, provenance: str = "PROVIDER_REPORTED",
    scope: str = "DOMAIN", source_record_id: str | None = None, endpoint: str = "",
    mode: str = "replay", outcome: str = "SUCCESS",
    extra_failure_reasons: Sequence[str] = (),
) -> ProvenanceRecord:
    reasons = list(provenance_failure_reasons(
        source_id=source_id, entity=entity, observation_time=observation_time,
        collection_time=collection_time, provenance=provenance, scope=scope, outcome=outcome,
    ))
    reasons.extend(extra_failure_reasons)
    fingerprint_input = "|".join((
        source_id, entity, str(observation_time or ""), str(collection_time or ""),
        str(source_record_id or ""),
    ))
    return ProvenanceRecord(
        source_id=sanitize_text(source_id), entity=sanitize_text(entity),
        observation_time=observation_time, collection_time=collection_time,
        provenance=provenance, scope=scope,
        source_record_id=sanitize_text(source_record_id) if source_record_id else None,
        content_fingerprint=hashlib.sha256(fingerprint_input.encode("utf-8")).hexdigest(),
        failure_reasons=tuple(dict.fromkeys(reasons)), endpoint=endpoint, mode=mode,
    )


@dataclass(frozen=True, slots=True)
class Endpoint:
    """Allowlist entry. ``cost_requests`` must be an explicit nonnegative int."""

    name: str
    path: str
    cost_requests: int = 1
    method: str = "GET"
    cacheable: bool = False
    supports_pagination: bool = False
    allowed_params: tuple[str, ...] = ()
    description: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "name": self.name, "path": self.path,
            "cost_requests": self.cost_requests, "method": self.method,
            "cacheable": self.cacheable, "supports_pagination": self.supports_pagination,
            "allowed_params": list(self.allowed_params), "description": self.description,
        }


ALLOWED_ENDPOINTS: dict[str, Endpoint] = {
    "subdomains_search": Endpoint(
        "subdomains_search", "/subdomains/search", cost_requests=1, cacheable=True,
        supports_pagination=True,
        allowed_params=("q", "domain", "tld", "max_depth", "limit", "cursor"),
        description="Passive CT hostname observation (ClickHouse); q >= 3 characters.",
    ),
    "domains": Endpoint(
        "domains", "/domains", cost_requests=1, cacheable=True,
        supports_pagination=True,
        allowed_params=("q", "tld", "limit", "cursor"),
        description="Passive registered-domain observation from CT / zone files.",
    ),
    "dns": Endpoint(
        "dns", "/dns/{domain}", cost_requests=1, cacheable=True,
        allowed_params=("domain", "type", "at"),
        description="Passive DNS lookup; never used for active scanning in DIE-05B-R.",
    ),
    "dns_history": Endpoint(
        "dns_history", "/dns/{domain}/history", cost_requests=1, cacheable=True,
        allowed_params=("domain", "type", "limit"),
        description="Historical passive DNS intervals, never current evidence.",
    ),
    "datasets": Endpoint(
        "datasets", "/datasets", cost_requests=1, cacheable=True,
        supports_pagination=True,
        allowed_params=("category", "limit", "cursor"),
        description="Metadata only; licensed $0 snapshot capped at 10,000 rows.",
    ),
    "dataset": Endpoint(
        "dataset", "/datasets/{id}", cost_requests=1, cacheable=True,
        allowed_params=("id",),
        description="Single dataset metadata; no file download is performed here.",
    ),
}


def resolve_endpoint(name: str, allowlist: Mapping[str, Endpoint] | None = None) -> Endpoint:
    endpoints = ALLOWED_ENDPOINTS if allowlist is None else allowlist
    endpoint = endpoints.get(name)
    if endpoint is None or endpoint.name != name:
        raise EndpointBlocked(f"endpoint {sanitize_text(name)!r} is not allowlisted")
    if (
        isinstance(endpoint.cost_requests, bool)
        or not isinstance(endpoint.cost_requests, int)
        or not 0 <= endpoint.cost_requests <= MAX_REQUESTS_PER_RUN
    ):
        raise EndpointBlocked("endpoint has no explicit bounded request cost")
    if endpoint.method != "GET":
        raise EndpointBlocked("only GET endpoints are permitted")
    if (
        not endpoint.path.startswith("/")
        or "://" in endpoint.path or ".." in endpoint.path
        or "?" in endpoint.path or "#" in endpoint.path or "\\" in endpoint.path
        or not re.fullmatch(r"/[A-Za-z0-9._/{}\-]*", endpoint.path)
    ):
        raise EndpointBlocked("endpoint path is not an allowlisted relative HTTPS path")
    return endpoint


def _read_key_from_path(path: str | Path) -> str:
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
            continue  # all other keys, including DB credentials, are ignored
        raw = match.group(1).strip().strip('"').strip("'")
        if raw:
            found = raw
    if found is None:
        raise CredentialError(f"{ENV_KEY_NAME} is not present in credential path")
    return found


def load_api_key(
    *, environ: Mapping[str, str] | None = None, credential_path: str | Path | None = None
) -> Secret:
    """Load only DNSNIFFER_API_KEY from an injected path or env mapping."""
    env = os.environ if environ is None else environ
    value = _read_key_from_path(credential_path) if credential_path is not None else env.get(ENV_KEY_NAME)
    if value is None or not str(value).strip():
        raise CredentialError(f"{ENV_KEY_NAME} is not set")
    return Secret(str(value).strip())


@dataclass(frozen=True, slots=True)
class ClientTimeout:
    connect: float = 3.0
    read: float = 5.0
    total: float = 10.0

    def __post_init__(self) -> None:
        for name in ("connect", "read", "total"):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, (int, float)) or not 0 < value <= 60:
                raise ValueError(f"{name} must be between 0 and 60 seconds")

    def as_dict(self) -> dict[str, float]:
        return {"connect": self.connect, "read": self.read, "total": self.total}


@dataclass(frozen=True, slots=True)
class TransportRequest:
    """Transport-neutral request. Contains no credential or key-bearing URL."""

    endpoint: str
    path: str
    params: tuple[tuple[str, str], ...]
    page: int
    timeout: ClientTimeout
    method: str = "GET"

    def safe_dict(self) -> dict[str, Any]:
        return {
            "endpoint": self.endpoint, "path": self.path,
            "params": dict(self.params), "page": self.page,
            "timeout": self.timeout.as_dict(), "method": self.method,
            "contains_secret": False,
        }


@dataclass(frozen=True, slots=True)
class TransportResponse:
    status_code: int
    body: bytes
    headers: Mapping[str, str] = field(default_factory=dict)

    def safe_dict(self) -> dict[str, Any]:
        return {
            "status_code": self.status_code, "body_bytes": len(self.body),
            "headers": {str(k): sanitize_text(v) for k, v in self.headers.items()},
        }


class Transport(Protocol):
    def request(self, request: TransportRequest) -> TransportResponse: ...


class NoNetworkTransport:
    def request(self, request: TransportRequest) -> TransportResponse:
        raise LiveTransportDisabled("live transport disabled; inject a replay/fake transport")


class HttpTransport:
    """Opt-in stdlib transport. Constructing it requires explicit enable_live."""

    def __init__(
        self, *, api_key: Secret, enable_live: bool, base_url: str = BASE_URL,
        verify_tls: bool = True,
    ) -> None:
        if not enable_live:
            raise LiveTransportDisabled("HttpTransport requires enable_live=True")
        if base_url != BASE_URL or not base_url.startswith("https://"):
            raise EndpointBlocked("base URL is not the allowlisted HTTPS endpoint")
        if not verify_tls:
            raise EndpointBlocked("TLS certificate verification is required")
        self._api_key = api_key
        self._verify_tls = verify_tls

    def request(self, request: TransportRequest) -> TransportResponse:
        context = ssl.create_default_context()
        context.check_hostname = True
        context.verify_mode = ssl.CERT_REQUIRED
        query = urllib.parse.urlencode(request.params)
        url = f"{BASE_URL}{request.path}" + (f"?{query}" if query else "")
        outgoing = urllib.request.Request(
            url,
            headers={
                "Authorization": f"Bearer {self._api_key.reveal()}",
                "Accept": "application/json",
            },
            method=request.method,
        )
        try:
            with urllib.request.urlopen(
                outgoing, timeout=request.timeout.total, context=context
            ) as response:
                body = response.read(MAX_PAYLOAD_BYTES + 1)
                headers = {str(k).lower(): str(v) for k, v in response.headers.items()}
                status = int(response.status)
        except urllib.error.HTTPError as exc:
            # An HTTP error is a real response: let the client classify it.
            body = exc.read(MAX_PAYLOAD_BYTES + 1)
            headers = {str(k).lower(): str(v) for k, v in exc.headers.items()}
            return TransportResponse(int(exc.code), body, headers)
        except (TimeoutError, OSError, urllib.error.URLError) as exc:
            # Never include exception text: it can contain a key-bearing URL.
            reason = getattr(exc, "reason", None)
            if isinstance(exc, TimeoutError) or isinstance(reason, TimeoutError):
                raise TimeoutErrorFromProvider("provider request timed out") from None
            raise TransportFailure("provider transport failed") from None
        return TransportResponse(status, body, headers)


@dataclass(frozen=True, slots=True)
class RequestMetadata:
    request_id: str
    endpoint: str
    page: int
    params: tuple[tuple[str, str], ...]
    cost_requests: int
    created_at: float
    attempts: int = 1
    error_kind: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "request_id": self.request_id, "endpoint": self.endpoint, "page": self.page,
            "params": dict(self.params), "cost_requests": self.cost_requests,
            "created_at": self.created_at, "attempts": self.attempts,
            "error_kind": self.error_kind, "policy_version": POLICY_VERSION,
            "contains_secret": False,
        }


@dataclass(slots=True)
class RequestLedger:
    """Fail-closed accounting of real requests against the owner ceiling."""

    ceiling: int = MAX_REQUESTS_PER_RUN
    clock: Callable[[], float] = time.time
    sequence: int = field(init=False)
    estimated_total: int = field(init=False)
    actual_total: int = field(init=False)
    requests_success: int = field(init=False)
    requests_failed: int = field(init=False)
    pages_fetched: int = field(init=False)
    cache_hits: int = field(init=False)
    dedup_hits: int = field(init=False)
    _refusals: list[str] = field(init=False)
    _error_counts: dict[str, int] = field(init=False)

    def __post_init__(self) -> None:
        if isinstance(self.ceiling, bool) or not isinstance(self.ceiling, int) or not 0 <= self.ceiling <= MAX_REQUESTS_PER_RUN:
            raise ValueError("ceiling must be 0..30 (owner ceiling)")
        self.sequence = 0
        self.estimated_total = 0
        self.actual_total = 0
        self.requests_success = 0
        self.requests_failed = 0
        self.pages_fetched = 0
        self.cache_hits = 0
        self.dedup_hits = 0
        self._refusals = []
        self._error_counts = {}

    @property
    def remaining(self) -> int:
        return max(0, self.ceiling - max(self.estimated_total, self.actual_total))

    def record_refusal(self, reason: str) -> None:
        self._refusals.append(str(reason))

    def reserve(self, cost: int, *, request_id: str = "") -> tuple[int, float]:
        if isinstance(cost, bool) or not isinstance(cost, int) or cost < 0:
            raise ValueError("cost must be a nonnegative integer")
        if cost > self.remaining:
            self.record_refusal("REQUEST_CAP_REACHED")
            raise RequestCapReached(f"request cost {cost} exceeds remaining {self.remaining}")
        self.sequence += 1
        self.estimated_total += cost
        return self.sequence, self.clock()

    def commit(self, cost: int, *, success: bool, error_kind: str | None = None) -> int:
        if self.sequence == 0:
            return 0
        self.actual_total += cost
        if success:
            self.requests_success += 1
        else:
            self.requests_failed += 1
            kind = str(error_kind or "UNKNOWN")
            self._error_counts[kind] = self._error_counts.get(kind, 0) + 1
        return cost

    def cache_hit(self) -> None:
        self.cache_hits += 1

    def dedup_hit(self) -> None:
        self.dedup_hits += 1

    def page_fetched(self) -> None:
        self.pages_fetched += 1

    def report(self) -> dict[str, Any]:
        return {
            "policy_version": POLICY_VERSION,
            "ceiling_requests": self.ceiling,
            "estimated_requests": self.estimated_total,
            "actual_requests": self.actual_total,
            "remaining_requests": self.remaining,
            "requests_success": self.requests_success,
            "requests_failed": self.requests_failed,
            "pages_fetched": self.pages_fetched,
            "cache_hits": self.cache_hits,
            "dedup_hits": self.dedup_hits,
            "refusals": list(self._refusals),
            "error_counts": dict(self._error_counts),
        }


@dataclass(frozen=True, slots=True)
class FetchResult:
    endpoint: str
    page: int
    records: tuple[dict[str, Any], ...]
    validated: ValidatedPage | None
    provenance: ProvenanceRecord
    metadata: RequestMetadata
    collection_time: str | None = None
    from_cache: bool = False
    dedup_hit: bool = False
    cost_requests: int = 0

    def as_dict(self) -> dict[str, Any]:
        return {
            "endpoint": self.endpoint, "page": self.page,
            "records": [dict(record) for record in self.records],
            "validated": self.validated.as_dict() if self.validated is not None else None,
            "provenance": self.provenance.as_dict(),
            "metadata": self.metadata.as_dict(),
            "collection_time": self.collection_time,
            "from_cache": self.from_cache, "dedup_hit": self.dedup_hit,
            "cost_requests": self.cost_requests,
        }


@dataclass(frozen=True, slots=True)
class PaginatedResult:
    endpoint: str
    pages: tuple[int, ...]
    records: tuple[dict[str, Any], ...]
    requests_total: int
    truncated: bool
    results: tuple[FetchResult, ...]

    def require_complete(self) -> None:
        if self.truncated:
            raise PaginationTruncated("paginated run was truncated at the page cap")

    def as_dict(self) -> dict[str, Any]:
        return {
            "policy_version": POLICY_VERSION,
            "production_equivalent": PRODUCTION_EQUIVALENT,
            "endpoint": self.endpoint, "pages": list(self.pages),
            "records": [dict(record) for record in self.records],
            "requests_total": self.requests_total, "truncated": self.truncated,
            "results": [item.as_dict() for item in self.results],
        }


class DnsnifferClient:
    """Offline-by-default bounded client. Inject a transport for tests/replay."""

    def __init__(
        self, *, ledger: RequestLedger | None = None, api_key: Secret | None = None,
        transport: Transport | None = None, allowlist: Mapping[str, Endpoint] | None = None,
        clock: Callable[[], float] = time.time, max_response_bytes: int = MAX_PAYLOAD_BYTES,
        cache_max_entries: int = CACHE_MAX_ENTRIES,
        cache_ttl_seconds: float = CACHE_TTL_SECONDS,
        enable_live_transport: bool = False,
    ) -> None:
        if not 0 < max_response_bytes <= MAX_PAYLOAD_BYTES:
            raise ValueError("max_response_bytes is outside the experimental bound")
        if not 0 <= cache_max_entries <= 256 or cache_ttl_seconds < 0:
            raise ValueError("invalid cache policy")
        self._ledger = ledger if ledger is not None else RequestLedger(clock=clock)
        self._api_key = api_key
        self._allowlist = dict(ALLOWED_ENDPOINTS if allowlist is None else allowlist)
        self._clock = clock
        self._timeout = ClientTimeout()
        self._max_response_bytes = max_response_bytes
        self._cache_max_entries = cache_max_entries
        self._cache_ttl_seconds = cache_ttl_seconds
        self._cache: dict[str, tuple[float, FetchResult]] = {}
        self._seen: dict[str, FetchResult] = {}
        self.last_provenance: ProvenanceRecord | None = None
        if transport is not None:
            self._transport = transport
        elif enable_live_transport and api_key is not None:
            self._transport = HttpTransport(api_key=api_key, enable_live=True)
        else:
            self._transport = NoNetworkTransport()

    def __repr__(self) -> str:
        return (
            f"DnsnifferClient(endpoints={len(self._allowlist)}, "
            f"cache={len(self._cache)}, api_key=***REDACTED***)"
        )

    def _validate_params(self, endpoint: Endpoint, params: Mapping[str, Any] | None) -> dict[str, str]:
        if params is None:
            return {}
        if not isinstance(params, Mapping):
            raise InvalidParameter("params must be a mapping")
        allowed = frozenset(endpoint.allowed_params)
        clean: dict[str, str] = {}
        for key, value in params.items():
            name = str(key)
            if name not in allowed:
                raise InvalidParameter(f"parameter {sanitize_text(name)!r} is not allowed")
            text = str(value)
            if not _SAFE_VALUE_RE.fullmatch(text):
                raise InvalidParameter(f"parameter {name!r} has an invalid value")
            if name == "q" and len(text) < 3:
                raise InvalidParameter("q must be at least 3 characters")
            if name == "limit" and (not text.isdigit() or not 1 <= int(text) <= MAX_PER_PAGE):
                raise InvalidParameter("limit must be 1..1000")
            if name == "max_depth" and (not text.isdigit() or not 1 <= int(text) <= 20):
                raise InvalidParameter("max_depth must be 1..20")
            clean[name] = text
        return clean

    def _build_path(self, endpoint: Endpoint, clean: dict[str, str]) -> tuple[str, dict[str, str]]:
        """Substitute path tokens; never let a parameter inject a path segment."""
        path = endpoint.path
        query = dict(clean)
        placeholders = re.findall(r"\{([a-z_]+)\}", path)
        for token in placeholders:
            value = query.pop(token, None)
            if value is None:
                raise InvalidParameter(f"missing path parameter {token!r}")
            if token == "id":
                if not _NUMERIC_ID_RE.fullmatch(value):
                    raise InvalidParameter("dataset id must be numeric")
            elif not _PATH_TOKEN_RE.fullmatch(value):
                raise InvalidParameter(f"invalid path parameter {token!r}")
            path = path.replace("{" + token + "}", value)
        if "{" in path or "}" in path:
            raise EndpointBlocked("unresolved endpoint path placeholder")
        if ".." in path or "?" in path or "#" in path or "\\" in path:
            raise EndpointBlocked("unsafe endpoint path")
        return path, query

    @staticmethod
    def _fingerprint(endpoint: str, params: Mapping[str, str], page: int) -> str:
        canonical = endpoint + "|" + "|".join(f"{k}={v}" for k, v in sorted(params.items())) + f"|page={page}"
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    def _provenance(
        self, endpoint: Endpoint, validated: ValidatedPage, collection_time: str | None
    ) -> ProvenanceRecord:
        first = validated.records[0] if validated.records else {}
        observed, _ = observation_times(first)
        return make_provenance(
            source_id=f"dnsniffer:{endpoint.name}",
            entity=str(first.get("_canonical_name", "")),
            observation_time=observed, collection_time=collection_time,
            provenance="PROVIDER_REPORTED", scope="DOMAIN", endpoint=endpoint.name,
            mode="live" if isinstance(self._transport, HttpTransport) else "replay",
        )

    def _fail(self, endpoint: Endpoint, error: DnsnifferError) -> None:
        self._ledger.commit(endpoint.cost_requests, success=False, error_kind=error.kind)
        self.last_provenance = make_provenance(
            source_id=f"dnsniffer:{endpoint.name}", entity="", observation_time=None,
            collection_time=None, endpoint=endpoint.name, outcome="FAILED",
            extra_failure_reasons=(f"FAILURE_{error.kind}",),
        )
        raise error

    def _classify_status(self, status: int, payload: Mapping[str, Any] | None) -> DnsnifferError:
        error = (payload or {}).get("error")
        code = str(error.get("code", "")).upper() if isinstance(error, Mapping) else ""
        message = str(error.get("message", "provider request failed")) if isinstance(error, Mapping) else "provider request failed"
        detail = sanitize_text(message, self._api_key)
        if status in (401, 403) or "AUTH" in code or "KEY" in code:
            return AuthenticationError(detail)
        if status == 429 or "RATE" in code:
            return RateLimitError(detail)
        if status in (500, 502, 503, 504) or "UNAVAIL" in code or "TIMEOUT" in code:
            return ServiceUnavailableError(detail)
        if status == 400 or "INVALID" in code:
            return MalformedResponse(detail)
        return DnsnifferError(detail)

    def fetch(
        self, endpoint_name: str, *, params: Mapping[str, Any] | None = None, page: int = 1
    ) -> FetchResult:
        """Fetch one validated page. One attempt; never retries."""
        try:
            endpoint = resolve_endpoint(endpoint_name, self._allowlist)
        except EndpointBlocked:
            self._ledger.record_refusal("ENDPOINT_BLOCKED")
            raise
        if isinstance(page, bool) or not isinstance(page, int) or not 1 <= page <= MAX_PAGES:
            self._ledger.record_refusal("INVALID_PAGINATION")
            raise InvalidPagination(f"page must be between 1 and {MAX_PAGES}")
        clean = self._validate_params(endpoint, params)
        path, query = self._build_path(endpoint, clean)
        fingerprint = self._fingerprint(endpoint.name, clean, page)
        now = self._clock()

        cached = self._cache.get(fingerprint)
        if cached is not None:
            if now - cached[0] <= self._cache_ttl_seconds:
                self._ledger.cache_hit()
                return replace(cached[1], from_cache=True, dedup_hit=False)
            del self._cache[fingerprint]
        if fingerprint in self._seen:
            self._ledger.dedup_hit()
            return replace(self._seen[fingerprint], from_cache=False, dedup_hit=True)

        if isinstance(self._transport, NoNetworkTransport):
            self._ledger.record_refusal("LIVE_TRANSPORT_DISABLED")
            raise LiveTransportDisabled("live transport disabled; inject a replay/fake transport")

        if self._ledger.remaining < endpoint.cost_requests:
            self._ledger.record_refusal("REQUEST_CAP_REACHED")
            raise RequestCapReached("owner ceiling of 30 real requests reached")

        seq, created = self._ledger.reserve(endpoint.cost_requests)
        request_id = f"dns-{seq:04d}-{fingerprint[:8]}"
        request = TransportRequest(
            endpoint=endpoint.name, path=path,
            params=tuple(sorted(query.items())), page=page, timeout=self._timeout,
        )
        try:
            response = self._transport.request(request)
        except DnsnifferError as exc:
            self._fail(endpoint, exc)
            raise  # pragma: no cover
        except Exception as exc:
            reason = getattr(exc, "reason", None)
            timeout = isinstance(exc, TimeoutError) or isinstance(reason, TimeoutError)
            error = (
                TimeoutErrorFromProvider("provider request timed out", endpoint=endpoint.name, page=page)
                if timeout else
                TransportFailure("provider transport failed", endpoint=endpoint.name, page=page)
            )
            self._fail(endpoint, error)
            raise  # pragma: no cover

        if len(response.body) > self._max_response_bytes:
            self._fail(endpoint, ResponseTooLarge("response exceeded the byte cap", endpoint=endpoint.name, page=page))
        if response.status_code != 200:
            self._fail(endpoint, self._classify_status(response.status_code, None))
        try:
            payload = json.loads(response.body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._fail(endpoint, MalformedResponse("response is not valid JSON", endpoint=endpoint.name, page=page))
            raise  # pragma: no cover
        if not isinstance(payload, dict):
            self._fail(endpoint, MalformedResponse("response payload is not an object", endpoint=endpoint.name, page=page))
        if "error" in payload:
            self._fail(endpoint, self._classify_status(response.status_code, payload))
        try:
            validated = validate_response(endpoint.name, payload, page=page)
        except SchemaValidationError as exc:
            self._fail(endpoint, MalformedResponse("; ".join(exc.reasons), endpoint=endpoint.name, page=page))
            raise  # pragma: no cover

        self._ledger.commit(endpoint.cost_requests, success=True)
        date_header = response.headers.get("date") or response.headers.get("Date")
        collection_time = (
            str(date_header) if date_header
            else datetime.fromtimestamp(now, timezone.utc).isoformat().replace("+00:00", "Z")
        )
        metadata = RequestMetadata(
            request_id=request_id, endpoint=endpoint.name, page=page,
            params=tuple(sorted(query.items())), cost_requests=endpoint.cost_requests,
            created_at=now, attempts=1, error_kind=None,
        )
        provenance = self._provenance(endpoint, validated, collection_time)
        self.last_provenance = provenance
        result = FetchResult(
            endpoint=endpoint.name, page=page, records=validated.records,
            validated=validated, provenance=provenance, metadata=metadata,
            collection_time=collection_time, cost_requests=endpoint.cost_requests,
        )
        self._seen[fingerprint] = result
        if endpoint.cacheable:
            if len(self._cache) >= self._cache_max_entries:
                self._cache.pop(next(iter(self._cache)))
            self._cache[fingerprint] = (now, result)
        return result

    def paginate(
        self, endpoint_name: str, *, params: Mapping[str, Any] | None = None,
        max_pages: int = 1, per_page: int = DEFAULT_PER_PAGE,
    ) -> PaginatedResult:
        """Fetch a bounded number of cursor pages, charging each request."""
        endpoint = resolve_endpoint(endpoint_name, self._allowlist)
        if not endpoint.supports_pagination:
            raise RequestBlocked(f"endpoint {endpoint.name} is not paginable")
        if isinstance(max_pages, bool) or not isinstance(max_pages, int) or not 1 <= max_pages <= MAX_PAGES:
            raise InvalidPagination(f"max_pages must be between 1 and {MAX_PAGES}")
        supplied = dict(params or {})
        supplied["limit"] = str(per_page)
        pages: list[int] = []
        results: list[FetchResult] = []
        records: list[dict[str, Any]] = []
        seen_cursors: set[str] = set()
        truncated = False
        page = 1
        cursor: str | None = None
        while page <= max_pages:
            call_params = dict(supplied)
            if cursor is not None:
                call_params["cursor"] = cursor
            result = self.fetch(endpoint.name, params=call_params, page=page)
            results.append(result)
            pages.append(page)
            records.extend(result.records)
            self._ledger.page_fetched()
            next_cursor = result.validated.next_cursor if result.validated is not None else None
            if not next_cursor:
                break
            if next_cursor in seen_cursors:
                truncated = True
                self._ledger.record_refusal("PAGINATION_CURSOR_LOOP")
                break
            seen_cursors.add(next_cursor)
            cursor = next_cursor
            page += 1
            if page > max_pages:
                truncated = True
                self._ledger.record_refusal("PAGINATION_TRUNCATED")
                break
        return PaginatedResult(
            endpoint=endpoint.name, pages=tuple(pages), records=tuple(records),
            requests_total=sum(item.cost_requests for item in results),
            truncated=truncated, results=tuple(results),
        )

    def safe_report(self) -> dict[str, Any]:
        """Auditable state with no credential, key-bearing URL or raw body."""
        return {
            "policy_version": POLICY_VERSION,
            "production_equivalent": PRODUCTION_EQUIVALENT,
            "api_key": "***REDACTED***",
            "max_requests_per_run": MAX_REQUESTS_PER_RUN,
            "permitted_snapshot_rows": MAX_PERMITTED_SNAPSHOT_ROWS,
            "permitted_snapshots": PERMITTED_SNAPSHOTS,
            "cache_entries": len(self._cache),
            "deduplicated_requests": len(self._seen),
            "endpoints": sorted(self._allowlist),
            "ledger": self._ledger.report(),
        }


__all__ = [
    "POLICY_VERSION", "PRODUCTION_EQUIVALENT", "THREAT_VERDICT", "BASE_URL",
    "ENV_KEY_NAME", "MAX_REQUESTS_PER_RUN", "MAX_PERMITTED_SNAPSHOT_ROWS",
    "PERMITTED_SNAPSHOTS", "MAX_PAYLOAD_BYTES", "MAX_RECORDS_PER_PAGE",
    "MAX_PAGES", "MAX_PER_PAGE", "CredentialError", "EndpointError",
    "EndpointBlocked", "RequestBlocked", "InvalidParameter", "InvalidPagination",
    "RequestCapReached", "PaginationTruncated", "LiveTransportDisabled",
    "DnsnifferError", "AuthenticationError", "RateLimitError",
    "ServiceUnavailableError", "MalformedResponse", "ResponseTooLarge",
    "TimeoutErrorFromProvider", "TransportFailure", "SchemaValidationError",
    "Secret", "sanitize_text", "sanitize_payload", "ValidatedPage",
    "validate_response", "observation_times", "provenance_failure_reasons",
    "ProvenanceRecord", "make_provenance", "Endpoint", "ALLOWED_ENDPOINTS",
    "resolve_endpoint", "load_api_key", "ClientTimeout", "TransportRequest",
    "TransportResponse", "Transport", "NoNetworkTransport", "HttpTransport",
    "RequestMetadata", "RequestLedger", "FetchResult", "PaginatedResult",
    "DnsnifferClient",
]
