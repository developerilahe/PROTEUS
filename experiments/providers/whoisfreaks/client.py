"""Bounded experimental WhoisFreaks client.

Safety properties (all enforced in code, not just documentation):

* the only credential read is ``WHOISFREAKS_API_KEY`` (env or explicit path);
* endpoints are allowlisted with explicit costs — an unknown/missing cost blocks
  the request before any transport is called;
* no live network by default; a live transport needs a separate explicit opt-in;
* strict timeouts, TLS verification, response-size cap and schema validation;
* one attempt only — no retries — with classified errors and sanitized metadata;
* pagination is bounded and charged per page; dedup and bounded TTL cache avoid
  repeat spend without hiding accounting.

Nothing here is imported by production code and nothing here calls a provider
from tests/CI unless a test injects a deterministic transport.
"""
from __future__ import annotations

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
from pathlib import Path
from typing import Any, Protocol

from .ledger import CreditLedger
from .schema import (
    MAX_PAYLOAD_BYTES,
    ProvenanceRecord,
    SchemaValidationError,
    Secret,
    ValidatedPage,
    make_provenance,
    sanitize_text,
    validate_response,
)

POLICY_VERSION = "wf-experimental-client-v1"
PRODUCTION_EQUIVALENT = False
BASE_URL = "https://api.whoisfreaks.com"
ENV_KEY_NAME = "WHOISFREAKS_API_KEY"
CREDENTIAL_PATH_MAX_BYTES = 64 * 1024
MAX_PAGES = 10
MAX_REQUESTS_PER_RUN = 50
MAX_PER_PAGE = 100
DEFAULT_PER_PAGE = 20
CACHE_MAX_ENTRIES = 64
CACHE_TTL_SECONDS = 300.0
_KEY_LINE_RE = re.compile(r"^WHOISFREAKS_API_KEY\s*=\s*(.*)$")
_SAFE_VALUE_RE = re.compile(r"^[A-Za-z0-9._\-]{1,128}$")


class CredentialError(RuntimeError):
    """Credential loading failed; the message never contains a secret value."""


class EndpointError(RuntimeError):
    """Endpoint policy failure (blocked before any request)."""


class EndpointBlocked(EndpointError):
    """The endpoint is unknown, has no explicit cost, or is not permitted."""


class RequestBlocked(RuntimeError):
    """A request was refused before transport."""


class InvalidParameter(RequestBlocked):
    """A parameter is not on the endpoint's strict allowlist or is malformed."""


class InvalidPagination(RequestBlocked):
    """Page number/page size is outside the bounded range."""


class PaginationNotSupported(RequestBlocked):
    """The endpoint is not marked as paginable."""


class PaginationTruncated(RuntimeError):
    """A paginated run hit its page cap; it must not be reported as complete."""


class WhoisFreaksError(RuntimeError):
    """Classified provider error. Messages are sanitized, never key-bearing."""

    kind = "PROVIDER_ERROR"

    def __init__(self, message: str, *, endpoint: str = "", page: int | None = None) -> None:
        self.endpoint = endpoint
        self.page = page
        super().__init__(sanitize_text(message))


class AuthenticationError(WhoisFreaksError):
    kind = "AUTH"


class RateLimitError(WhoisFreaksError):
    kind = "RATE_LIMIT"


class InsufficientCreditsError(WhoisFreaksError):
    kind = "INSUFFICIENT_CREDITS"


class MalformedResponse(WhoisFreaksError):
    kind = "MALFORMED"


class ResponseTooLarge(MalformedResponse):
    pass


class TimeoutErrorFromProvider(WhoisFreaksError):
    kind = "TIMEOUT"


class TransportFailure(WhoisFreaksError):
    kind = "TRANSPORT"


class LiveTransportDisabled(RequestBlocked):
    """Live transport is opt-in; replay/fake transports must be injected."""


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


@dataclass(frozen=True, slots=True)
class Endpoint:
    """Allowlist entry. ``cost_credits=None`` means unknown cost => blocked."""

    name: str
    path: str
    cost_credits: int | None = None
    method: str = "GET"
    cacheable: bool = False
    supports_pagination: bool = False
    allowed_params: tuple[str, ...] = ()
    description: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "path": self.path,
            "cost_credits": self.cost_credits,
            "method": self.method,
            "cacheable": self.cacheable,
            "supports_pagination": self.supports_pagination,
            "allowed_params": list(self.allowed_params),
            "description": self.description,
        }


# Paths are experimental placeholders; none has been contacted by tests/CI.
# Costs are explicit credits per successful request/page (not inferred).
ALLOWED_ENDPOINTS: dict[str, Endpoint] = {
    "nrd_sample": Endpoint(
        "nrd_sample", "/v3.1/download/domainer/sample/gtld",
        cost_credits=0, cacheable=True, allowed_params=("whois",),
        description="Free gTLD NRD sample; $0 at acquisition; offline replay only.",
    ),
    "domain_available": Endpoint(
        "domain_available", "/v3.1/domain/available",
        cost_credits=1, cacheable=True, allowed_params=("domainName",),
        description="Single-domain availability; illustrative experimental cost.",
    ),
    "domain_whois": Endpoint(
        "domain_whois", "/v3.1/domain/whois",
        cost_credits=2, allowed_params=("domainName",),
        description="Single-domain WHOIS; no personal fields retained.",
    ),
    "domain_bulk": Endpoint(
        "domain_bulk", "/v3.1/domain/bulk",
        cost_credits=3, supports_pagination=True, allowed_params=("limit",),
        description="Bulk lookup; one charge per page; bounded pagination.",
    ),
}


def resolve_endpoint(
    name: str, allowlist: Mapping[str, Endpoint] | None = None
) -> Endpoint:
    """Resolve an allowlisted endpoint with an explicit, nonnegative cost."""
    endpoints = ALLOWED_ENDPOINTS if allowlist is None else allowlist
    endpoint = endpoints.get(name)
    if endpoint is None or endpoint.name != name:
        raise EndpointBlocked(f"endpoint {sanitize_text(name)!r} is not allowlisted")
    if endpoint.cost_credits is None or (
        isinstance(endpoint.cost_credits, bool)
        or not isinstance(endpoint.cost_credits, int)
        or endpoint.cost_credits < 0
    ):
        raise EndpointBlocked("endpoint has no explicit nonnegative cost")
    if endpoint.method != "GET":
        raise EndpointBlocked("only GET endpoints are permitted")
    path = endpoint.path
    if (
        not path.startswith("/")
        or "://" in path
        or ".." in path
        or "?" in path
        or "#" in path
        or "\\" in path
        or not re.fullmatch(r"/[A-Za-z0-9._/\-]*", path)
    ):
        raise EndpointBlocked("endpoint path is not an allowlisted relative HTTPS path")
    return endpoint


def _read_key_from_credential_path(path: str | Path) -> str:
    """Parse only WHOISFREAKS_API_KEY from an explicitly supplied file."""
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
            continue  # other keys, including DB credentials, are ignored entirely
        raw = match.group(1).strip().strip('"').strip("'")
        if raw:
            found = raw
    if found is None:
        raise CredentialError(f"{ENV_KEY_NAME} is not present in credential path")
    return found


def load_api_key(
    *, environ: Mapping[str, str] | None = None, credential_path: str | Path | None = None
) -> Secret:
    """Load only WHOISFREAKS_API_KEY from env or an explicit credential path."""
    env = os.environ if environ is None else environ
    value = _read_key_from_credential_path(credential_path) if credential_path is not None else env.get(ENV_KEY_NAME)
    if value is None or not str(value).strip():
        raise CredentialError(f"{ENV_KEY_NAME} is not set")
    return Secret(str(value).strip())


@dataclass(frozen=True, slots=True)
class TransportRequest:
    """Transport-neutral request. Contains no credential and no key-bearing URL."""

    endpoint: str
    path: str
    params: tuple[tuple[str, str], ...]
    page: int
    timeout: ClientTimeout
    method: str = "GET"

    def safe_dict(self) -> dict[str, Any]:
        return {
            "endpoint": self.endpoint,
            "path": self.path,
            "params": dict(self.params),
            "page": self.page,
            "timeout": self.timeout.as_dict(),
            "method": self.method,
            "contains_secret": False,
        }


@dataclass(frozen=True, slots=True)
class TransportResponse:
    status_code: int
    body: bytes
    headers: Mapping[str, str] = field(default_factory=dict)

    def safe_dict(self) -> dict[str, Any]:
        return {
            "status_code": self.status_code,
            "body_bytes": len(self.body),
            "headers": {str(k): sanitize_text(v) for k, v in self.headers.items()},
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
        api_key: Secret,
        enable_live: bool,
        base_url: str = BASE_URL,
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
        context = ssl.create_default_context()  # verifies chain and hostname
        context.check_hostname = True
        context.verify_mode = ssl.CERT_REQUIRED
        query = urllib.parse.urlencode(request.params)
        url = f"{BASE_URL}{request.path}" + (f"?{query}" if query else "")
        outgoing = urllib.request.Request(
            url,
            headers={
                "X-WhoisFreaks-Api-Key": self._api_key.reveal(),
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
        except (socket_timeout_types(), urllib.error.URLError) as exc:
            # Never include exception text: it can contain a key-bearing URL.
            if _is_timeout(exc):
                raise TimeoutErrorFromProvider("provider request timed out") from None
            raise TransportFailure("provider transport failed") from None
        return TransportResponse(status, body, headers)


def socket_timeout_types() -> tuple[type[BaseException], ...]:
    import socket
    return (TimeoutError, socket.timeout)


def _is_timeout(exc: BaseException) -> bool:
    import socket
    if isinstance(exc, (TimeoutError, socket.timeout)):
        return True
    reason = getattr(exc, "reason", None)
    return isinstance(reason, (TimeoutError, socket.timeout))


@dataclass(frozen=True, slots=True)
class RequestMetadata:
    request_id: str
    endpoint: str
    page: int
    params: tuple[tuple[str, str], ...]
    estimated_cost: int
    actual_cost: int
    created_at: float
    attempts: int = 1
    error_kind: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "request_id": self.request_id,
            "endpoint": self.endpoint,
            "page": self.page,
            "params": dict(self.params),
            "estimated_cost": self.estimated_cost,
            "actual_cost": self.actual_cost,
            "created_at": self.created_at,
            "attempts": self.attempts,
            "error_kind": self.error_kind,
            "policy_version": POLICY_VERSION,
            "contains_secret": False,
        }


@dataclass(frozen=True, slots=True)
class FetchResult:
    endpoint: str
    page: int
    records: tuple[dict[str, Any], ...]
    validated: ValidatedPage | None
    provenance: ProvenanceRecord
    metadata: RequestMetadata
    from_cache: bool = False
    dedup_hit: bool = False
    cost_charged: int = 0

    def as_dict(self) -> dict[str, Any]:
        return {
            "endpoint": self.endpoint,
            "page": self.page,
            "records": [dict(record) for record in self.records],
            "validated": self.validated.as_dict() if self.validated is not None else None,
            "provenance": self.provenance.as_dict(),
            "metadata": self.metadata.as_dict(),
            "from_cache": self.from_cache,
            "dedup_hit": self.dedup_hit,
            "cost_charged": self.cost_charged,
        }


@dataclass(frozen=True, slots=True)
class PaginatedResult:
    endpoint: str
    pages: tuple[int, ...]
    records: tuple[dict[str, Any], ...]
    cost_total: int
    truncated: bool
    provenance: tuple[ProvenanceRecord, ...]
    results: tuple[FetchResult, ...]

    def require_complete(self) -> None:
        if self.truncated:
            raise PaginationTruncated("paginated run was truncated at the page cap")

    def as_dict(self) -> dict[str, Any]:
        return {
            "policy_version": POLICY_VERSION,
            "production_equivalent": PRODUCTION_EQUIVALENT,
            "endpoint": self.endpoint,
            "pages": list(self.pages),
            "records": [dict(record) for record in self.records],
            "cost_total": self.cost_total,
            "truncated": self.truncated,
            "provenance": [item.as_dict() for item in self.provenance],
            "results": [item.as_dict() for item in self.results],
        }


class WhoisFreaksClient:
    """Offline-by-default, bounded client. Inject a transport for tests/replay."""

    def __init__(
        self,
        *,
        ledger: CreditLedger,
        api_key: Secret | None = None,
        transport: Transport | None = None,
        allowlist: Mapping[str, Endpoint] | None = None,
        clock: Callable[[], float] = time.time,
        max_response_bytes: int = MAX_PAYLOAD_BYTES,
        cache_max_entries: int = CACHE_MAX_ENTRIES,
        cache_ttl_seconds: float = CACHE_TTL_SECONDS,
        enable_live_transport: bool = False,
    ) -> None:
        if not 0 < max_response_bytes <= MAX_PAYLOAD_BYTES:
            raise ValueError("max_response_bytes is outside the experimental bound")
        if not 0 <= cache_max_entries <= 256 or cache_ttl_seconds < 0:
            raise ValueError("invalid cache policy")
        self._ledger = ledger
        self._api_key = api_key
        self._allowlist = dict(ALLOWED_ENDPOINTS if allowlist is None else allowlist)
        self._clock = clock
        self._timeout = ClientTimeout()
        self._max_response_bytes = max_response_bytes
        self._cache_max_entries = cache_max_entries
        self._cache_ttl_seconds = cache_ttl_seconds
        self._cache: dict[str, tuple[float, FetchResult]] = {}
        self._seen: dict[str, FetchResult] = {}
        self._request_sequence = 0
        self.last_provenance: ProvenanceRecord | None = None
        if transport is not None:
            self._transport = transport
        elif enable_live_transport and api_key is not None:
            self._transport = HttpTransport(api_key=api_key, enable_live=True)
        else:
            self._transport = NoNetworkTransport()

    def __repr__(self) -> str:
        return (
            f"WhoisFreaksClient(endpoints={len(self._allowlist)}, "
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
            clean[name] = text
        return clean

    @staticmethod
    def _fingerprint(endpoint: str, params: Mapping[str, str], page: int) -> str:
        import hashlib
        canonical = endpoint + "|" + "|".join(f"{k}={v}" for k, v in sorted(params.items())) + f"|page={page}"
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    def _provenance(self, endpoint: Endpoint, validated: ValidatedPage) -> ProvenanceRecord:
        first = validated.records[0] if validated.records else {}
        observation_time = first.get("registration_date") or first.get("observed_at") or first.get("snapshot_date")
        collection_time = first.get("collected_at")
        scope = str(first.get("scope", "DOMAIN")).upper()
        observation_time = str(observation_time) if observation_time is not None else None
        collection_time = str(collection_time) if collection_time is not None else None
        return make_provenance(
            source_id=f"whoisfreaks:{endpoint.name}",
            entity=str(first.get("domain", "")),
            observation_time=observation_time,
            collection_time=collection_time,
            provenance="PROVIDER_REPORTED",
            scope=scope,
            source_record_id=first.get("source_record_id"),
            endpoint=endpoint.name,
            payload=validated.as_dict(),
        )

    def _fail(
        self,
        reservation: Any,
        endpoint: Endpoint,
        error: WhoisFreaksError,
    ) -> None:
        reason = error.kind.upper()
        self._ledger.commit(reservation, actual_cost=0, success=False, error_kind=reason)
        self.last_provenance = make_provenance(
            source_id=f"whoisfreaks:{endpoint.name}",
            entity="",
            observation_time=None,
            collection_time=None,
            endpoint=endpoint.name,
            outcome="FAILED",
            extra_failure_reasons=(f"FAILURE_{reason}",),
        )
        raise error

    def _classify_status(self, status: int, payload: Mapping[str, Any] | None) -> WhoisFreaksError:
        code = str((payload or {}).get("code", "")).upper()
        detail = sanitize_text(
            str((payload or {}).get("message", "provider request failed")), self._api_key
        )
        if status in (401, 403) or "AUTH" in code:
            return AuthenticationError(detail)
        if status == 429 or "RATE" in code:
            return RateLimitError(detail)
        if status == 402 or "CREDIT" in code or "BALANCE" in code:
            return InsufficientCreditsError(detail)
        if status == 400 or "MALFORM" in code:
            return MalformedResponse(detail)
        return WhoisFreaksError(detail)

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
        clean_params = self._validate_params(endpoint, params)
        if self._request_sequence >= MAX_REQUESTS_PER_RUN:
            self._ledger.record_refusal("REQUEST_CAP_REACHED")
            raise RequestBlocked("experimental request cap reached")
        fingerprint = self._fingerprint(endpoint.name, clean_params, page)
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

        estimate = int(endpoint.cost_credits)
        self._request_sequence += 1
        request_id = f"wf-{self._request_sequence:04d}-{fingerprint[:8]}"
        reservation = self._ledger.reserve(estimate, request_id=request_id)
        request = TransportRequest(
            endpoint=endpoint.name,
            path=endpoint.path,
            params=tuple(sorted(clean_params.items())),
            page=page,
            timeout=self._timeout,
        )
        try:
            response = self._transport.request(request)
        except WhoisFreaksError as exc:
            self._fail(reservation, endpoint, exc)
            raise  # pragma: no cover - _fail always raises
        except Exception as exc:
            kind = "TIMEOUT" if _is_timeout(exc) else "TRANSPORT"
            error = (
                TimeoutErrorFromProvider("provider request timed out", endpoint=endpoint.name, page=page)
                if kind == "TIMEOUT"
                else TransportFailure("provider transport failed", endpoint=endpoint.name, page=page)
            )
            self._fail(reservation, endpoint, error)
            raise  # pragma: no cover - _fail always raises

        if len(response.body) > self._max_response_bytes:
            self._fail(
                reservation, endpoint,
                ResponseTooLarge("response exceeded the byte cap", endpoint=endpoint.name, page=page),
            )
        if response.status_code != 200:
            self._fail(
                reservation, endpoint,
                self._classify_status(response.status_code, None),
            )
        try:
            payload = json.loads(response.body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._fail(
                reservation, endpoint,
                MalformedResponse("response is not valid JSON", endpoint=endpoint.name, page=page),
            )
            raise  # pragma: no cover
        if not isinstance(payload, dict):
            self._fail(
                reservation, endpoint,
                MalformedResponse("response payload is not an object", endpoint=endpoint.name, page=page),
            )
        status_text = str(payload.get("status", "")).upper()
        if status_text in ("ERROR", "FAILED"):
            self._fail(
                reservation, endpoint,
                self._classify_status(response.status_code, payload),
            )
        try:
            validated = validate_response(endpoint.name, payload, page=page)
        except SchemaValidationError as exc:
            self._fail(
                reservation, endpoint,
                MalformedResponse("; ".join(exc.reasons), endpoint=endpoint.name, page=page),
            )
            raise  # pragma: no cover

        actual = validated.charge_credits if validated.charge_credits is not None else estimate
        charged = self._ledger.commit(reservation, actual_cost=actual, success=True, error_kind=None)
        final_metadata = RequestMetadata(
            request_id=request_id,
            endpoint=endpoint.name,
            page=page,
            params=tuple(sorted(clean_params.items())),
            estimated_cost=estimate,
            actual_cost=charged,
            created_at=now,
            attempts=1,
            error_kind=None,
        )
        provenance = self._provenance(endpoint, validated)
        self.last_provenance = provenance
        result = FetchResult(
            endpoint=endpoint.name,
            page=page,
            records=validated.records,
            validated=validated,
            provenance=provenance,
            metadata=final_metadata,
            cost_charged=charged,
        )
        self._seen[fingerprint] = result
        if endpoint.cacheable:
            if len(self._cache) >= self._cache_max_entries:
                oldest = next(iter(self._cache))
                del self._cache[oldest]
            self._cache[fingerprint] = (now, result)
        return result

    def paginate(
        self,
        endpoint_name: str,
        *,
        params: Mapping[str, Any] | None = None,
        max_pages: int = MAX_PAGES,
        per_page: int = DEFAULT_PER_PAGE,
    ) -> PaginatedResult:
        """Fetch a bounded number of pages, charging each page separately."""
        endpoint = resolve_endpoint(endpoint_name, self._allowlist)
        if not endpoint.supports_pagination:
            raise PaginationNotSupported(f"endpoint {endpoint.name} is not paginable")
        if isinstance(max_pages, bool) or not isinstance(max_pages, int) or not 1 <= max_pages <= MAX_PAGES:
            raise InvalidPagination(f"max_pages must be between 1 and {MAX_PAGES}")
        if isinstance(per_page, bool) or not isinstance(per_page, int) or not 1 <= per_page <= MAX_PER_PAGE:
            raise InvalidPagination(f"per_page must be between 1 and {MAX_PER_PAGE}")
        supplied = dict(params or {})
        if "limit" in endpoint.allowed_params:
            supplied["limit"] = str(per_page)

        pages: list[int] = []
        results: list[FetchResult] = []
        records: list[dict[str, Any]] = []
        seen_cursors: set[str] = set()
        truncated = False
        page = 1
        while page <= max_pages:
            result = self.fetch(endpoint.name, params=supplied, page=page)
            results.append(result)
            pages.append(page)
            records.extend(result.records)
            self._ledger.page_fetched()
            cursor = result.validated.next_cursor if result.validated is not None else None
            if cursor is None:
                break
            if cursor in seen_cursors:
                truncated = True
                self._ledger.record_refusal("PAGINATION_CURSOR_LOOP")
                break
            seen_cursors.add(cursor)
            page += 1
            if page > max_pages:
                truncated = True
                self._ledger.record_refusal("PAGINATION_TRUNCATED")
                break

        total = sum(result.cost_charged for result in results)
        return PaginatedResult(
            endpoint=endpoint.name,
            pages=tuple(pages),
            records=tuple(records),
            cost_total=total,
            truncated=truncated,
            provenance=tuple(result.provenance for result in results),
            results=tuple(results),
        )

    def safe_report(self) -> dict[str, Any]:
        """Auditable state with no credential, key-bearing URL or raw body."""
        return {
            "policy_version": POLICY_VERSION,
            "production_equivalent": PRODUCTION_EQUIVALENT,
            "api_key": "***REDACTED***",
            "cache_entries": len(self._cache),
            "deduplicated_requests": len(self._seen),
            "endpoints": sorted(self._allowlist),
            "ledger": self._ledger.report().as_dict(),
        }


__all__ = [
    "POLICY_VERSION", "PRODUCTION_EQUIVALENT", "BASE_URL", "ENV_KEY_NAME",
    "MAX_PAGES", "MAX_REQUESTS_PER_RUN", "MAX_PAYLOAD_BYTES", "CredentialError",
    "EndpointError", "EndpointBlocked", "RequestBlocked", "InvalidParameter",
    "InvalidPagination", "PaginationNotSupported", "PaginationTruncated",
    "WhoisFreaksError", "AuthenticationError", "RateLimitError",
    "InsufficientCreditsError", "MalformedResponse", "ResponseTooLarge",
    "TimeoutErrorFromProvider", "TransportFailure", "LiveTransportDisabled",
    "ClientTimeout", "Endpoint", "ALLOWED_ENDPOINTS", "resolve_endpoint",
    "load_api_key", "TransportRequest", "TransportResponse", "Transport",
    "NoNetworkTransport", "HttpTransport", "RequestMetadata", "FetchResult",
    "PaginatedResult", "WhoisFreaksClient",
]
