"""Conditional WhoisJSON fallback adapter (DIE-07A).

Offline-by-default, fail-closed, production-capable but **not activated**. It
reimplements the bounded logic of ``experiments/providers/whoisjson`` inside
``core`` without importing anything from ``experiments``.

Enforced properties:

* native RDAP stays primary; a provider request is made only on RDAP failure,
  an important missing registration field, or an explicitly *permitted*
  investigation's corroboration request;
* only three capabilities exist: WHOIS fallback, conditional DNS enrichment and
  a certificate fallback that is disabled by default. No subdomain enumeration,
  reverse WHOIS, e-mail intelligence or monitoring;
* every observation carries provenance, licence reference, collection time and
  an explicit ``UNKNOWN`` observation time when the provider supplied none;
* conflicting provider values are recorded, never silently written over native
  values; a provider no-match is never an authoritative negative;
* Basic-plan accounting is shared across endpoints (1,000/month, 20/min, 3 h
  cache, forced refresh 2x and disabled by default) with concurrency-safe
  reservation, Remaining-Requests reconciliation and stop-on-exhaustion;
* restart-safe quota storage is not authorized (no migration), so
  ``requires_durable_quota=True`` blocks every live transport in production.

No network call, credential read, DB/Neon access, migration or scoring change
happens on import or by default. Tests inject a deterministic transport.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any, Protocol

# ---------------------------------------------------------------------------
# Defensive policy gate: policy only, no activation, no modification of policy.
# ---------------------------------------------------------------------------
try:  # pragma: no cover - exercised through POLICY_AVAILABLE in tests
    from core.providers.policy import Capability as _PolicyCapability
    from core.providers.policy import Environment as _PolicyEnvironment
    from core.providers.policy import Operation as _PolicyOperation
    from core.providers.policy import ProviderPolicyRegistry as _PolicyRegistry

    POLICY_AVAILABLE = True
except Exception:  # fail closed if the policy module is absent or broken
    _PolicyCapability = None
    _PolicyEnvironment = None
    _PolicyOperation = None
    _PolicyRegistry = None
    POLICY_AVAILABLE = False

# DIE-07B: one shared durable accounting seam for both production adapters.
from .ipinfo import (  # noqa: E402 - must follow the defensive policy import
    ACCOUNTING_AVAILABLE,
    ActivationDecision,
    AccountingSession,
    AccountingUnavailable,
    CancellationToken,
    Cancelled as _IpinfoCancelled,
    QuotaDenied,
    accounting_status,
    classify_runtime_for_gate,
    DEFAULT_ACCOUNT_REQUEST_CEILING,
    evaluate_activation,
    finalize_from_exception,
    parse_remaining_header,
    status_value,
)

POLICY_VERSION = "die07a-whoisjson-adapter-v1"
PROVIDER_ID = "whoisjson"
BASE_URL = "https://whoisjson.com/api/v1"
ENV_KEY_NAME = "WHOISJSON_API_KEY"
THREAT_VERDICT = "NO_THREAT_VERDICT"
PROVENANCE = "PROVIDER_REPORTED"
UNKNOWN_TIME = "UNKNOWN"

MONTHLY_REQUEST_CEILING = 1_000
RATE_LIMIT_PER_MINUTE = 20
MIN_REQUEST_INTERVAL_SECONDS = 3.1  # <= 20 requests/minute with a safety margin
CACHE_TTL_SECONDS = 3 * 3600.0  # provider-documented server cache duration
FORCED_REFRESH_ENABLED = False  # costs 2x; not authorized
FORCED_REFRESH_COST = 2
MAX_PAYLOAD_BYTES = 1_000_000
CREDENTIAL_PATH_MAX_BYTES = 64 * 1024
MAX_STRING_CHARS = 512
MAX_NESTING_DEPTH = 8

# Durable, restart-safe accounting would need a migration/DB change, which is
# explicitly out of scope. These constants therefore block live execution.
REQUIRES_DURABLE_QUOTA = True
DURABLE_QUOTA_AVAILABLE = False

LICENSE_REFERENCE_FALLBACK = (
    "WhoisJSON pricing/ToS: Basic $0, 1,000 requests/month shared across all "
    "endpoints, 20/min, 3-hour cache, _forceRefresh=1 costs 2x; commercial use "
    "permitted with attribution, GDPR/ICANN duties and no OEM/resale without a "
    "written agreement (verified 2026-11-29)"
)

_KEY_LINE_RE = re.compile(r"^WHOISJSON_API_KEY\s*=\s*(.*)$")
_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9.\-]{0,251}[A-Za-z0-9])?$")
_SAFE_VALUE_RE = re.compile(r"^[A-Za-z0-9._\-]{1,253}$")
_BEARER_RE = re.compile(r"(?i)(?:bearer|token=)\s*[A-Za-z0-9._\-]+")
_SECRET_QUERY_RE = re.compile(
    r"(?i)(api[_-]?key|token|secret|password|authorization)"
    r"(\s*=\s*|\s*:\s*)(?!\[REDACTED\])[^\s&,'\"]+(?=[&,'\"\s]|$)"
)

_PERSONAL_KEYS = frozenset({
    "contacts", "contact", "registrant", "registrant_name", "registrant_email",
    "registrant_phone", "registrant_address", "admin", "admin_email", "admin_phone",
    "tech", "tech_email", "tech_phone", "billing", "billing_email", "billing_phone",
    "person", "organization", "email", "phone", "fax", "address", "street", "city",
    "postal_code", "country", "created_by", "updated_by", "hostmaster",
})
_SECRET_KEYS = frozenset({
    "apikey", "api_key", "api-key", "key", "token", "access_token",
    "authorization", "secret", "client_secret", "password",
})
IMPORTANT_REGISTRATION_FIELDS: tuple[str, ...] = (
    "registration_date", "expiration_date", "registrar", "domain_statuses", "nameservers",
)


# ---------------------------------------------------------------------------
# Enums and typed values
# ---------------------------------------------------------------------------
class AdapterCapability(str, Enum):
    WHOIS_FALLBACK = "whois_fallback"
    CONDITIONAL_DNS = "conditional_dns"
    CERTIFICATE_FALLBACK = "certificate_fallback"


class CollectionOutcome(str, Enum):
    SUCCESS = "success"
    NO_MATCH = "no_match"
    NOT_REQUESTED = "not_requested"
    BLOCKED_POLICY = "blocked_policy"
    BLOCKED_CAPABILITY = "blocked_capability"
    BLOCKED_ACTIVATION = "blocked_activation"
    BLOCKED_QUOTA = "blocked_quota"
    BLOCKED_RATE_LIMIT = "blocked_rate_limit"
    BLOCKED_TRANSPORT = "blocked_transport"
    FAILURE = "failure"


class FallbackReason(str, Enum):
    RDAP_SUCCESS_COMPLETE = "RDAP_SUCCESS_COMPLETE"
    RDAP_FAILED_OR_UNSUPPORTED = "RDAP_FAILED_OR_UNSUPPORTED"
    RDAP_INCOMPLETE = "RDAP_INCOMPLETE"
    CORROBORATION_REQUESTED = "CORROBORATION_REQUESTED"
    CORROBORATION_NOT_PERMITTED = "CORROBORATION_NOT_PERMITTED"
    RDAP_AUTHORITATIVE_NEGATIVE = "RDAP_AUTHORITATIVE_NEGATIVE"


class AdapterError(RuntimeError):
    """Base class; all messages are redacted before being exposed."""


class BlockedError(AdapterError):
    """Refused before transport (policy, quota, rate, parameter)."""


class DuplicateReservation(BlockedError):
    """Another adapter/process already reserved this request; skip transport."""


class EndpointBlocked(BlockedError):
    pass


class InvalidParameter(BlockedError):
    pass


class QuotaExhausted(BlockedError):
    pass


class RateLimitExceeded(BlockedError):
    """No implicit wait or retry: the caller may try again after wait_seconds."""

    def __init__(self, message: str, *, wait_seconds: float = 0.0) -> None:
        self.wait_seconds = max(0.0, float(wait_seconds))
        super().__init__(message)


class ForcedRefreshDisabled(BlockedError):
    pass


class TransportBlocked(BlockedError):
    pass


class PolicyDenied(BlockedError):
    pass


class Cancelled(BlockedError):
    """Cooperative cancellation; the reservation is finalized as CANCELLED."""

    reason_code = "CANCELLED"


class ProviderError(AdapterError):
    kind = "PROVIDER_ERROR"

    def __init__(self, message: str, *, endpoint: str = "") -> None:
        self.endpoint = endpoint
        super().__init__(sanitize_text(message))


class AuthenticationError(ProviderError):
    kind = "AUTH"


class RateLimitError(ProviderError):
    kind = "RATE_LIMIT"


class InsufficientCreditsError(ProviderError):
    kind = "INSUFFICIENT_CREDITS"


class MalformedResponse(ProviderError):
    kind = "MALFORMED"


class ResponseTooLarge(MalformedResponse):
    pass


class TimeoutErrorFromProvider(ProviderError):
    kind = "TIMEOUT"


class TransportFailure(ProviderError):
    kind = "TRANSPORT"


class Secret:
    """Credential holder whose repr/str never reveal the wrapped value."""

    __slots__ = ("_value",)

    def __init__(self, value: str) -> None:
        if not isinstance(value, str) or not value:
            raise ValueError("secret value must be a non-empty string")
        self._value = value

    def reveal(self) -> str:
        """Explicit, auditable disclosure; never used by repr/str/logging."""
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
    value = _BEARER_RE.sub("[REDACTED]", value)
    if secret is not None:
        value = value.replace(secret.reveal(), "[REDACTED]")
    return _SECRET_QUERY_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}[REDACTED]", value)


def sanitize_payload(
    payload: Any, *, depth: int = 0, discarded: list[str] | None = None
) -> tuple[Any, int]:
    """Return a copy with credentials and personal/oversized values removed."""
    counter = discarded if discarded is not None else []
    if depth > MAX_NESTING_DEPTH:
        counter.append("nesting_depth")
        return "[DISCARDED]", len(counter)
    if isinstance(payload, Mapping):
        clean: dict[str, Any] = {}
        for key, value in payload.items():
            lowered = str(key).lower()
            if lowered in _SECRET_KEYS or lowered in _PERSONAL_KEYS or str(key).startswith("_"):
                counter.append(lowered)
                continue
            clean[str(key)] = sanitize_payload(value, depth=depth + 1, discarded=counter)[0]
        return clean, len(counter)
    if isinstance(payload, (list, tuple)):
        return [
            sanitize_payload(item, depth=depth + 1, discarded=counter)[0] for item in payload
        ], len(counter)
    if isinstance(payload, str):
        if len(payload) > MAX_STRING_CHARS:
            counter.append("long_string")
            return payload[:MAX_STRING_CHARS], len(counter)
        return payload, len(counter)
    if isinstance(payload, (int, float, bool)) or payload is None:
        return payload, len(counter)
    counter.append(type(payload).__name__)
    return "[DISCARDED]", len(counter)


def redaction_signal(payload: Any) -> bool | None:
    """Detect a redaction marker without retaining any registrant value."""
    if not isinstance(payload, Mapping):
        return None
    contacts = payload.get("contacts", payload.get("registrant"))
    if contacts is None:
        return None
    blob = json.dumps(contacts, sort_keys=True, ensure_ascii=False).lower()
    return any(marker in blob for marker in ("redact", "anonym", "privacy"))


def normalize_timestamp(value: Any) -> tuple[str | None, str | None]:
    """Normalize a provider timestamp and label its timezone assumption."""
    if value is None or value == "":
        return None, None
    if not isinstance(value, str):
        return None, "INVALID_TYPE"
    text = value.strip()
    iso = text.replace(" ", "T") if " " in text and "T" not in text else text
    try:
        parsed = datetime.fromisoformat(iso.replace("Z", "+00:00"))
    except ValueError:
        return None, "UNPARSEABLE"
    if parsed.tzinfo is None:
        return parsed.isoformat() + "Z", "UTC_UNVERIFIED"
    return parsed.astimezone(timezone.utc).isoformat().replace("+00:00", "Z"), "EXPLICIT_OFFSET"


def _read_key_from_credential_path(path: str | Path) -> str:
    try:
        resolved = Path(path)
        if resolved.stat().st_size > CREDENTIAL_PATH_MAX_BYTES:
            raise AdapterError("credential path is too large")
        text = resolved.read_text(encoding="utf-8")
    except (OSError, ValueError) as exc:
        raise AdapterError(f"cannot read credential path: {type(exc).__name__}") from None
    found: str | None = None
    for line in text.splitlines():
        match = _KEY_LINE_RE.match(line.strip())
        if match is None:
            continue  # other keys (including DB credentials) are ignored entirely
        raw = match.group(1).strip().strip('"').strip("'")
        if raw:
            found = raw
    if found is None:
        raise AdapterError(f"{ENV_KEY_NAME} is not present in credential path")
    return found


def load_api_key(
    *, environ: Mapping[str, str] | None = None, credential_path: str | Path | None = None
) -> Secret:
    """Load only WHOISJSON_API_KEY from env or an explicit credential path."""
    env = os.environ if environ is None else environ
    value = (
        _read_key_from_credential_path(credential_path)
        if credential_path is not None
        else env.get(ENV_KEY_NAME)
    )
    if value is None or not str(value).strip():
        raise AdapterError(f"{ENV_KEY_NAME} is not set")
    return Secret(str(value).strip())


@dataclass(frozen=True, slots=True)
class ClientTimeout:
    connect: float = 5.0
    read: float = 10.0
    total: float = 15.0

    def __post_init__(self) -> None:
        for name in ("connect", "read", "total"):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, (int, float)) or not 0 < value <= 60:
                raise ValueError(f"{name} must be a number between 0 and 60 seconds")

    def as_tuple(self) -> tuple[float, float]:
        return (self.connect, self.read)


@dataclass(frozen=True, slots=True)
class Endpoint:
    name: str
    path: str
    capability: AdapterCapability
    cost_requests: int = 1
    allowed_params: tuple[str, ...] = ("domain",)


ALLOWED_ENDPOINTS: dict[str, Endpoint] = {
    "whois": Endpoint("whois", "/whois", AdapterCapability.WHOIS_FALLBACK),
    "nslookup": Endpoint("nslookup", "/nslookup", AdapterCapability.CONDITIONAL_DNS),
    "ssl_cert_check": Endpoint(
        "ssl_cert_check", "/ssl-cert-check", AdapterCapability.CERTIFICATE_FALLBACK
    ),
}
_CAPABILITY_ENDPOINT: Mapping[AdapterCapability, str] = {
    AdapterCapability.WHOIS_FALLBACK: "whois",
    AdapterCapability.CONDITIONAL_DNS: "nslookup",
    AdapterCapability.CERTIFICATE_FALLBACK: "ssl_cert_check",
}
_POLICY_CAPABILITY: Mapping[AdapterCapability, Any] = {
    AdapterCapability.WHOIS_FALLBACK: (
        _PolicyCapability.WHOIS_LOOKUP if POLICY_AVAILABLE else None
    ),
    AdapterCapability.CONDITIONAL_DNS: (
        _PolicyCapability.DNS_LOOKUP if POLICY_AVAILABLE else None
    ),
    AdapterCapability.CERTIFICATE_FALLBACK: (
        _PolicyCapability.TLS_CERTIFICATE if POLICY_AVAILABLE else None
    ),
}


def resolve_endpoint(name: str, allowlist: Mapping[str, Endpoint] | None = None) -> Endpoint:
    """Resolve an allowlisted relative HTTPS path with an explicit positive cost."""
    endpoints = ALLOWED_ENDPOINTS if allowlist is None else allowlist
    endpoint = endpoints.get(name)
    if endpoint is None or endpoint.name != name:
        raise EndpointBlocked(f"endpoint {sanitize_text(name)!r} is not allowlisted")
    if (isinstance(endpoint.cost_requests, bool) or not isinstance(endpoint.cost_requests, int)
            or not 1 <= endpoint.cost_requests <= 2):
        raise EndpointBlocked("endpoint has no explicit bounded request cost")
    path = endpoint.path
    if (not path.startswith("/") or "://" in path or ".." in path or "?" in path
            or "#" in path or "\\" in path
            or not re.fullmatch(r"/[A-Za-z0-9._/\-]*", path)):
        raise EndpointBlocked("endpoint path is not an allowlisted relative HTTPS path")
    return endpoint


@dataclass(frozen=True, slots=True)
class ValidatedObservation:
    endpoint: str
    entity: str
    fields: dict[str, Any]
    observation_time: str | None
    observation_time_status: str | None
    collection_time: str | None
    timestamp_assumptions: tuple[str, ...]
    discarded_fields: int
    result_kind: str
    dns_status: str | None = None
    ttl_status: str = "NOT_APPLICABLE"
    redaction_signal: bool | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "endpoint": self.endpoint,
            "entity": self.entity,
            "fields": dict(self.fields),
            "observation_time": self.observation_time,
            "observation_time_status": self.observation_time_status,
            "collection_time": self.collection_time,
            "timestamp_assumptions": list(self.timestamp_assumptions),
            "discarded_fields": self.discarded_fields,
            "result_kind": self.result_kind,
            "dns_status": self.dns_status,
            "ttl_status": self.ttl_status,
            "redaction_signal": self.redaction_signal,
        }


class SchemaValidationError(ValueError):
    def __init__(self, reasons: Sequence[str]) -> None:
        self.reasons = tuple(reasons)
        super().__init__("response failed schema validation: " + ", ".join(self.reasons))


def _bounded_int(value: Any, *, minimum: int, maximum: int) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int) or not minimum <= value <= maximum:
        return None
    return value


def _string_list(value: Any, *, key: str, reasons: list[str], limit: int = 256) -> list[str]:
    if value is None:
        return []
    if not isinstance(value, list):
        reasons.append(f"INVALID_{key.upper()}")
        return []
    out: list[str] = []
    for item in value[:limit]:
        if isinstance(item, str) and item.strip():
            out.append(item[:MAX_STRING_CHARS])
        elif isinstance(item, (int, float)) and not isinstance(item, bool):
            out.append(str(item))
        else:
            reasons.append(f"INVALID_{key.upper()}_ENTRY")
    return out


def validate_response(
    endpoint: str, payload: Any, *, collection_time: str, query_domain: str | None = None
) -> ValidatedObservation:
    """Validate one sanitized response; fail closed on malformed data."""
    reasons: list[str] = []
    if not isinstance(payload, Mapping):
        raise SchemaValidationError(("PAYLOAD_NOT_OBJECT",))
    clean, discarded = sanitize_payload(payload)
    assert isinstance(clean, dict)
    entity = str(clean.get("name") or clean.get("domain") or query_domain or "").strip().lower().rstrip(".")
    if not entity or len(entity) > 253 or not _DOMAIN_RE.fullmatch(entity):
        reasons.append("INVALID_ENTITY")
    # PIC-04: a response naming a different subject than the one queried must
    # never be attributed to the queried domain (mirrors IPinfo's IP check).
    explicit_entity = str(clean.get("name") or clean.get("domain") or "").strip()
    if explicit_entity and query_domain:
        def _canon(value: str) -> str:
            text = value.strip().lower().rstrip(".")
            try:
                return text.encode("idna").decode("ascii")
            except (UnicodeError, ValueError):
                return text
        if _canon(explicit_entity) != _canon(str(query_domain)):
            reasons.append("SUBJECT_MISMATCH")
    assumptions: list[str] = []
    fields: dict[str, Any] = {}
    observation_time: str | None = None
    observation_time_status: str | None = None
    result_kind = "VALUE"
    dns_status: str | None = None
    ttl_status = "NOT_APPLICABLE"
    redaction: bool | None = None

    if endpoint == "whois":
        redaction = redaction_signal(payload)
        if "registered" in clean and not isinstance(clean["registered"], bool):
            reasons.append("INVALID_REGISTERED")
        for key in ("created", "changed", "expires"):
            if key in clean and clean[key] not in (None, ""):
                value = clean[key]
                ts, assumption = normalize_timestamp(value)
                if ts is None:
                    reasons.append(f"INVALID_{key.upper()}")
                else:
                    # PIC-04: store the normalized timestamp (was raw string),
                    # so downstream merges do not see false format conflicts.
                    fields[key] = ts
                    assumptions.append(f"{key}:{assumption}")
                    if key == "created":
                        observation_time = ts
                        observation_time_status = assumption
        if "status" in clean:
            if not isinstance(clean["status"], list):
                reasons.append("INVALID_STATUS")
            else:
                fields["status"] = _string_list(clean["status"], key="status", reasons=reasons)
        if "nameserver" in clean:
            if not isinstance(clean["nameserver"], list):
                reasons.append("INVALID_NAMESERVER")
            else:
                fields["nameserver"] = _string_list(
                    clean["nameserver"], key="nameserver", reasons=reasons
                )
        registrar = clean.get("registrar")
        if registrar is not None:
            if not isinstance(registrar, Mapping):
                reasons.append("INVALID_REGISTRAR")
            else:
                fields["registrar"] = {
                    "id": str(registrar.get("id", ""))[:64],
                    "name": str(registrar.get("name", ""))[:MAX_STRING_CHARS],
                }
        for key in ("dnssec", "whoisserver"):
            if key in clean and clean[key] is not None:
                fields[key] = str(clean[key])[:MAX_STRING_CHARS]
        if clean.get("registered") is False:
            result_kind = "NO_MATCH"

    elif endpoint == "nslookup":
        ttl_status = "NOT_SUPPLIED"
        for key in ("A", "AAAA", "NS", "TXT", "CNAME"):
            fields[key] = _string_list(clean.get(key), key=key, reasons=reasons)
        for key in ("MX", "CAA"):
            value = clean.get(key)
            if value is None:
                fields[key] = []
            elif not isinstance(value, list):
                reasons.append(f"INVALID_{key.upper()}")
            else:
                rows: list[dict[str, Any]] = []
                for item in value[:128]:
                    if not isinstance(item, Mapping):
                        reasons.append(f"INVALID_{key.upper()}_ENTRY")
                        continue
                    rows.append({
                        k: item[k] for k in ("exchange", "priority", "tag", "value", "flags")
                        if k in item
                    })
                    if key == "MX" and "exchange" not in rows[-1]:
                        reasons.append("INVALID_MX_ENTRY")
                fields[key] = rows
        soa = clean.get("SOA")
        if soa is not None:
            if not isinstance(soa, Mapping):
                reasons.append("INVALID_SOA")
            else:
                fields["SOA"] = {
                    k: soa[k] for k in ("nsname", "hostmaster", "serial", "refresh",
                                       "retry", "expire", "minttl")
                    if k in soa
                }
        for key in ("DMARC", "BIMI", "MTASTS", "TLSRPT"):
            fields[key] = _string_list(clean.get(key), key=key, reasons=reasons)
        dns_status = clean.get("status") or clean.get("dns_status") or clean.get("error")
        if dns_status is not None:
            dns_status = str(dns_status)[:64].upper()
        if dns_status in {"NXDOMAIN", "SERVFAIL", "REFUSED"}:
            result_kind = dns_status
        elif not any(fields.get(k) for k in ("A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA")):
            result_kind = "NODATA"
        ttl = clean.get("ttl") or clean.get("TTL")
        if ttl is not None:
            bounded = _bounded_int(ttl, minimum=0, maximum=2_147_483_647)
            if bounded is None and isinstance(ttl, Mapping):
                fields["ttl"] = {
                    str(k): _bounded_int(v, minimum=0, maximum=2_147_483_647)
                    for k, v in list(ttl.items())[:32]
                }
                ttl_status = "PROVIDER_SUPPLIED"
            elif bounded is not None:
                fields["ttl"] = bounded
                ttl_status = "PROVIDER_SUPPLIED"
            else:
                reasons.append("INVALID_TTL")

    elif endpoint == "ssl_cert_check":
        if "valid" in clean and not isinstance(clean["valid"], bool):
            reasons.append("INVALID_VALID")
        if "valid" in clean:
            fields["valid"] = clean["valid"]
        for key in ("valid_from", "valid_to", "not_before", "not_after"):
            if key in clean and clean[key] not in (None, ""):
                ts, assumption = normalize_timestamp(clean[key])
                if ts is None:
                    reasons.append(f"INVALID_{key.upper()}")
                else:
                    fields[key] = ts  # PIC-04: normalized (see whois branch)
                    assumptions.append(f"{key}:{assumption}")
                    if key in ("valid_from", "not_before") and observation_time is None:
                        observation_time = ts
                        observation_time_status = assumption
        for key in ("issuer", "subject", "details"):
            if key in clean and clean[key] is not None:
                if not isinstance(clean[key], Mapping):
                    reasons.append(f"INVALID_{key.upper()}")
                else:
                    fields[key] = dict(clean[key])
        details = fields.get("details", {})
        if isinstance(details, Mapping):
            subject = details.get("subject")
            if isinstance(subject, Mapping):
                fields["subject"] = dict(subject)
            serial = details.get("serialNumber")
            if serial is not None:
                fields["serialNumber"] = str(serial)[:128]
            for key in ("fingerprint", "fingerprintSha256", "fingerprint256", "fingerprint512",
                        "sha256", "sha1", "signatureAlgorithm"):
                if key in details:
                    fields[key] = str(details[key])[:256]
            san = (
                details.get("subjectAltName") or details.get("subjectaltname")
                or details.get("san") or clean.get("san")
            )
            if san is not None:
                entries = ([part.strip() for part in san.split(",") if part.strip()]
                           if isinstance(san, str) else san if isinstance(san, list) else [san])
                fields["san"] = _string_list(entries, key="san", reasons=reasons)
            chain = details.get("chain") or clean.get("chain")
            if chain is not None:
                fields["chain_length"] = len(chain) if isinstance(chain, list) else None
        if clean.get("valid") is False:
            result_kind = "INVALID_CERT"
    else:
        raise SchemaValidationError(("UNSUPPORTED_ENDPOINT",))

    if reasons:
        raise SchemaValidationError(tuple(dict.fromkeys(reasons)))
    return ValidatedObservation(
        endpoint=endpoint, entity=entity, fields=fields,
        observation_time=observation_time,
        observation_time_status=observation_time_status or UNKNOWN_TIME,
        collection_time=collection_time,
        timestamp_assumptions=tuple(dict.fromkeys(assumptions)),
        discarded_fields=discarded, result_kind=result_kind, dns_status=dns_status,
        ttl_status=ttl_status, redaction_signal=redaction,
    )


@dataclass(frozen=True, slots=True)
class DnsSemantics:
    """Explicit caveats for a cached, provider-reported DNS observation."""

    result_kind: str
    negative_kind: str
    authoritative_negative: bool = False  # provider no-match is never authoritative
    ambiguous_negative: bool = False
    ttl_status: str = "NOT_SUPPLIED"
    observation_time_status: str = UNKNOWN_TIME
    provider_cache_seconds: float = CACHE_TTL_SECONDS
    semantics: str = "POSITIVE_PROVIDER_OBSERVATION"

    def as_dict(self) -> dict[str, Any]:
        return {
            "result_kind": self.result_kind,
            "negative_kind": self.negative_kind,
            "authoritative_negative": self.authoritative_negative,
            "ambiguous_negative": self.ambiguous_negative,
            "ttl_status": self.ttl_status,
            "observation_time_status": self.observation_time_status,
            "provider_cache_seconds": self.provider_cache_seconds,
            "semantics": self.semantics,
        }


def dns_semantics_for(observation: ValidatedObservation) -> DnsSemantics | None:
    """Interpret a DNS observation without inventing authority or TTL data."""
    if observation.endpoint != "nslookup":
        return None
    kind = observation.result_kind
    if kind in ("NXDOMAIN", "NODATA"):
        return DnsSemantics(
            result_kind=kind, negative_kind=f"PROVIDER_{kind}",
            ambiguous_negative=True, ttl_status=observation.ttl_status,
            observation_time_status=observation.observation_time_status or UNKNOWN_TIME,
            semantics="AMBIGUOUS_PROVIDER_NO_MATCH_NOT_AUTHORITATIVE",
        )
    if kind in ("SERVFAIL", "REFUSED"):
        return DnsSemantics(
            result_kind=kind, negative_kind="NONE", ambiguous_negative=True,
            ttl_status=observation.ttl_status,
            observation_time_status=observation.observation_time_status or UNKNOWN_TIME,
            semantics="PROVIDER_FAILURE_NOT_A_NEGATIVE_ANSWER",
        )
    return DnsSemantics(
        result_kind=kind, negative_kind="NONE", ttl_status=observation.ttl_status,
        observation_time_status=observation.observation_time_status or UNKNOWN_TIME,
    )


@dataclass(frozen=True, slots=True)
class Conflict:
    field: str
    native_value: Any
    provider_value: Any
    resolution: str = "PRESERVED_BOTH"

    def as_dict(self) -> dict[str, Any]:
        return {
            "field": self.field, "native_value": self.native_value,
            "provider_value": self.provider_value, "resolution": self.resolution,
        }


@dataclass(frozen=True, slots=True)
class MergedRegistration:
    """Native registration is untouched; provider-only values are labelled."""

    native: dict[str, Any]
    provider_only: dict[str, Any]
    conflicts: tuple[Conflict, ...] = ()

    def as_dict(self) -> dict[str, Any]:
        return {
            "native": dict(self.native),
            "native_preserved": True,
            "provider_only": dict(self.provider_only),
            "provider_provenance": PROVENANCE,
            "conflicts": [item.as_dict() for item in self.conflicts],
            "scoring_input": False,
        }


def merge_registration(native: Any, evidence: WhoisJsonEvidence) -> MergedRegistration:
    """Attach provider registration evidence; never overwrite native values."""
    if isinstance(native, Mapping):
        native_values = {key: native.get(key) for key in IMPORTANT_REGISTRATION_FIELDS}
    else:
        native_values = {
            key: getattr(native, key, None) for key in IMPORTANT_REGISTRATION_FIELDS
        }
    fields = evidence.fields
    registrar = fields.get("registrar")
    provider_values: dict[str, Any] = {
        "registration_date": fields.get("created"),
        "expiration_date": fields.get("expires"),
        "registrar": (registrar.get("name") if isinstance(registrar, Mapping) else None),
        "domain_statuses": tuple(fields.get("status") or ()),
        "nameservers": tuple(fields.get("nameserver") or ()),
    }
    native_values = {k: v for k, v in native_values.items() if v not in (None, "", (), [])}
    provider_only: dict[str, Any] = {}
    conflicts: list[Conflict] = []
    for key, value in provider_values.items():
        if value in (None, "", (), []):
            continue
        if key in native_values and native_values[key] != value:
            conflicts.append(Conflict(key, native_values[key], value))
        elif key not in native_values:
            provider_only[key] = value
    return MergedRegistration(native_values, provider_only, tuple(conflicts))


@dataclass(frozen=True, slots=True)
class WhoisJsonEvidence:
    """Typed evidence; never a scoring input or a product activation."""

    capability: AdapterCapability
    source_id: str
    entity: str
    license_reference: str
    collection_outcome: CollectionOutcome
    collection_time: str | None
    observed_at: str | None
    observed_at_status: str
    fields: dict[str, Any] = field(default_factory=dict)
    provenance: str = PROVENANCE
    source: str = PROVIDER_ID
    endpoint: str = ""
    failure_reasons: tuple[str, ...] = ()
    notes: tuple[str, ...] = ()
    dns_semantics: DnsSemantics | None = None
    conflicts: tuple[Conflict, ...] = ()
    redaction_signal: bool | None = None
    request_id: str | None = None
    raw_sha256: str | None = None
    from_cache: bool = False
    dedup_hit: bool = False
    cache_age_seconds: float = 0.0
    cost_charged: int = 0
    threat_verdict: str = THREAT_VERDICT
    policy_version: str = POLICY_VERSION
    production_equivalent: bool = False
    requires_durable_quota: bool = REQUIRES_DURABLE_QUOTA

    @property
    def is_admissible(self) -> bool:
        """A no-match is admissible as a provider observation, not as a fact."""
        return (
            self.collection_outcome in (CollectionOutcome.SUCCESS, CollectionOutcome.NO_MATCH)
            and not self.failure_reasons
        )

    def as_dict(self) -> dict[str, Any]:
        return {
            "capability": self.capability.value,
            "source_id": self.source_id,
            "source": self.source,
            "entity": self.entity,
            "license_reference": self.license_reference,
            "provenance": self.provenance,
            "collection_time": self.collection_time,
            "observed_at": self.observed_at,
            "observed_at_status": self.observed_at_status,
            "collection_outcome": self.collection_outcome.value,
            "fields": dict(self.fields),
            "failure_reasons": list(self.failure_reasons),
            "notes": list(self.notes),
            "dns_semantics": self.dns_semantics.as_dict() if self.dns_semantics else None,
            "conflicts": [item.as_dict() for item in self.conflicts],
            "redaction_signal": self.redaction_signal,
            "request_id": self.request_id,
            "raw_sha256": self.raw_sha256,
            "from_cache": self.from_cache,
            "dedup_hit": self.dedup_hit,
            "cache_age_seconds": round(self.cache_age_seconds, 4),
            "cost_charged": self.cost_charged,
            "threat_verdict": self.threat_verdict,
            "no_threat_verdict_meaning": "NO_THREAT_VERDICT is not a benign verdict",
            "policy_version": self.policy_version,
            "production_equivalent": self.production_equivalent,
            "requires_durable_quota": self.requires_durable_quota,
            "is_admissible": self.is_admissible,
            "contains_secret": False,
        }


def evidence_from_observation(
    capability: AdapterCapability,
    endpoint: str,
    observation: ValidatedObservation,
    *,
    license_reference: str = LICENSE_REFERENCE_FALLBACK,
    request_id: str | None = None,
    raw_sha256: str | None = None,
    from_cache: bool = False,
    dedup_hit: bool = False,
    cache_age_seconds: float = 0.0,
    cost_charged: int = 0,
) -> WhoisJsonEvidence:
    """Build typed evidence from a validated provider observation."""
    notes: list[str] = []
    failure_reasons: list[str] = []
    outcome = CollectionOutcome.SUCCESS
    kind = observation.result_kind
    if kind == "NO_MATCH":
        outcome = CollectionOutcome.NO_MATCH
        notes.append("PROVIDER_NO_MATCH_IS_NOT_AUTHORITATIVE_NEGATIVE")
    elif kind in ("NXDOMAIN", "NODATA"):
        notes.append("AMBIGUOUS_NEGATIVE_FROM_CACHED_PROVIDER")
    elif kind in ("SERVFAIL", "REFUSED"):
        outcome = CollectionOutcome.FAILURE
        failure_reasons.append(f"PROVIDER_RESULT_{kind}")
    elif kind == "INVALID_CERT":
        outcome = CollectionOutcome.FAILURE
        failure_reasons.append("PROVIDER_RESULT_INVALID_CERT")
        notes.append("CACHED_PROVIDER_CERT_DOES_NOT_PROVE_CURRENT_LIVE_HTTPS")
    if observation.redaction_signal is True:
        notes.append("REDACTION_PRESERVED")
    return WhoisJsonEvidence(
        capability=capability,
        source_id=f"{PROVIDER_ID}:{endpoint}",
        entity=observation.entity,
        license_reference=license_reference,
        collection_outcome=outcome,
        collection_time=observation.collection_time,
        observed_at=observation.observation_time,
        observed_at_status=observation.observation_time_status or UNKNOWN_TIME,
        fields=dict(observation.fields),
        failure_reasons=tuple(failure_reasons),
        notes=tuple(notes),
        dns_semantics=dns_semantics_for(observation),
        redaction_signal=observation.redaction_signal,
        request_id=request_id, raw_sha256=raw_sha256,
        from_cache=from_cache, dedup_hit=dedup_hit,
        cache_age_seconds=cache_age_seconds, cost_charged=cost_charged,
    )


@dataclass(frozen=True, slots=True)
class FallbackDecision:
    should_query: bool
    reason: FallbackReason
    missing_fields: tuple[str, ...] = ()

    def as_dict(self) -> dict[str, Any]:
        return {
            "should_query": self.should_query,
            "reason": self.reason.value,
            "missing_fields": list(self.missing_fields),
        }


def _registration_mapping(data: Any) -> dict[str, Any]:
    if data is None:
        return {}
    if isinstance(data, Mapping):
        return dict(data)
    if hasattr(data, "__dataclass_fields__"):
        return {key: getattr(data, key) for key in IMPORTANT_REGISTRATION_FIELDS}
    return {}


def should_query_whoisjson(
    rdap_result: Any, *, corroboration_requested: bool = False,
    permitted_investigation: bool = False,
) -> FallbackDecision:
    """Decide whether a fallback is warranted; native RDAP success wins."""
    if corroboration_requested:
        if not permitted_investigation:
            return FallbackDecision(False, FallbackReason.CORROBORATION_NOT_PERMITTED)
        return FallbackDecision(True, FallbackReason.CORROBORATION_REQUESTED)
    status = getattr(rdap_result, "status", None) if rdap_result is not None else None
    if status is None and isinstance(rdap_result, Mapping):
        status = rdap_result.get("status")
    status_text = str(getattr(status, "value", status) or "NOT_COLLECTED").upper()
    if status_text == "FOUND":
        data = getattr(rdap_result, "data", None) if rdap_result is not None else None
        if data is None and isinstance(rdap_result, Mapping):
            data = rdap_result.get("data")
        values = _registration_mapping(data)
        missing = tuple(
            key for key in IMPORTANT_REGISTRATION_FIELDS
            if values.get(key) in (None, "", (), [])
        )
        if missing:
            return FallbackDecision(True, FallbackReason.RDAP_INCOMPLETE, missing)
        return FallbackDecision(False, FallbackReason.RDAP_SUCCESS_COMPLETE)
    if status_text == "NO_RECORDS":
        return FallbackDecision(False, FallbackReason.RDAP_AUTHORITATIVE_NEGATIVE)
    return FallbackDecision(True, FallbackReason.RDAP_FAILED_OR_UNSUPPORTED)


# ---------------------------------------------------------------------------
# Shared, concurrency-safe quota accounting and cache
# ---------------------------------------------------------------------------
@dataclass(frozen=True, slots=True)
class QuotaConfig:
    monthly_request_ceiling: int = MONTHLY_REQUEST_CEILING
    rate_limit_per_minute: int = RATE_LIMIT_PER_MINUTE
    min_request_interval_seconds: float = MIN_REQUEST_INTERVAL_SECONDS
    cache_ttl_seconds: float = CACHE_TTL_SECONDS
    force_refresh_enabled: bool = FORCED_REFRESH_ENABLED
    forced_refresh_cost: int = FORCED_REFRESH_COST
    cache_max_entries: int = 64

    def __post_init__(self) -> None:
        if not 1 <= self.monthly_request_ceiling <= MONTHLY_REQUEST_CEILING:
            raise ValueError("monthly ceiling exceeds the verified Basic plan")
        if not 1 <= self.rate_limit_per_minute <= RATE_LIMIT_PER_MINUTE:
            raise ValueError("rate limit exceeds the verified Basic plan")
        if self.min_request_interval_seconds < 60.0 / self.rate_limit_per_minute:
            raise ValueError("request interval violates the verified rate limit")
        if self.forced_refresh_cost != FORCED_REFRESH_COST:
            raise ValueError("forced refresh cost must reflect the documented 2x charge")
        if not 0 <= self.cache_max_entries <= 256 or self.cache_ttl_seconds < 0:
            raise ValueError("invalid cache policy")


@dataclass(frozen=True, slots=True)
class RequestMetadata:
    request_id: str
    endpoint: str
    params: tuple[tuple[str, str], ...]
    estimated_cost: int
    actual_cost: int
    created_at: float
    status_code: int = 0
    remaining_requests: str | None = None
    elapsed_seconds: float = 0.0
    error_kind: str | None = None
    reservation_id: str | None = None
    accounting_status: str | None = None
    durable_quota: bool = False

    def as_dict(self) -> dict[str, Any]:
        return {
            "request_id": self.request_id, "endpoint": self.endpoint,
            "params": dict(self.params), "estimated_cost": self.estimated_cost,
            "actual_cost": self.actual_cost, "created_at": self.created_at,
            "status_code": self.status_code,
            "remaining_requests": self.remaining_requests,
            "elapsed_seconds": round(self.elapsed_seconds, 4),
            "error_kind": self.error_kind, "policy_version": POLICY_VERSION,
            "reservation_id": self.reservation_id,
            "accounting_status": self.accounting_status,
            "durable_quota": self.durable_quota,
            "contains_secret": False,
        }


@dataclass(frozen=True, slots=True)
class FetchResult:
    endpoint: str
    validated: ValidatedObservation
    metadata: RequestMetadata
    raw_sha256: str
    from_cache: bool = False
    dedup_hit: bool = False
    cost_charged: int = 0
    cache_age_seconds: float = 0.0


class QuotaLedger:
    """In-memory, shared monthly accounting; not restart-safe by design."""

    def __init__(self, config: QuotaConfig | None = None, clock: Callable[[], float] = time.time) -> None:
        self.config = config or QuotaConfig()
        self._clock = clock
        self._lock = threading.Lock()
        self._count = 0
        self._last_request_at: float | None = None
        self._remaining_reported: int | None = None
        self._cache: dict[str, tuple[float, FetchResult]] = {}
        self._seen: dict[str, tuple[float, FetchResult]] = {}
        self._cache_hits = 0
        self._dedup_hits = 0
        self._header_unknown = False
        self._header_inconsistent = False
        self._external_consumption = 0
        self._refusals: list[str] = []
        self._error_counts: dict[str, int] = {}

    @staticmethod
    def fingerprint(endpoint: str, params: Mapping[str, str]) -> str:
        canonical = endpoint + "|" + "|".join(f"{k}={v}" for k, v in sorted(params.items()))
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    def cache_lookup(self, fingerprint: str) -> FetchResult | None:
        with self._lock:
            now = self._clock()
            entry = self._cache.get(fingerprint)
            if entry is not None:
                stored, result = entry
                age = max(0.0, now - stored)
                if age <= self.config.cache_ttl_seconds:
                    self._cache_hits += 1
                    return replace(result, from_cache=True, dedup_hit=False,
                                   cost_charged=0, cache_age_seconds=age)
                del self._cache[fingerprint]
            seen = self._seen.get(fingerprint)
            if seen is not None:
                stored, result = seen
                self._dedup_hits += 1
                return replace(result, from_cache=False, dedup_hit=True,
                               cost_charged=0, cache_age_seconds=max(0.0, now - stored))
            return None

    def reserve(self, endpoint: Endpoint, *, force_refresh: bool = False) -> int:
        """Reserve quota under a lock; never retry, wait or refund."""
        with self._lock:
            cost = endpoint.cost_requests * (
                self.config.forced_refresh_cost if force_refresh else 1
            )
            now = self._clock()
            if self._exhausted(cost):
                self._refusals.append("QUOTA_EXHAUSTED")
                raise QuotaExhausted("provider quota exhausted; no further request is made")
            if self._last_request_at is not None:
                wait = self.config.min_request_interval_seconds - (now - self._last_request_at)
                if wait > 0:
                    self._refusals.append("RATE_LIMIT")
                    raise RateLimitExceeded(
                        "rate limit reached; no implicit wait or retry", wait_seconds=wait
                    )
            if self._count + cost > self.config.monthly_request_ceiling:
                self._refusals.append("QUOTA_EXHAUSTED")
                raise QuotaExhausted("monthly request ceiling would be exceeded")
            self._count += cost
            self._last_request_at = now
            return cost

    def _exhausted(self, cost: int = 1) -> bool:
        if self._count + cost > self.config.monthly_request_ceiling:
            return True
        if self._remaining_reported is None:
            return False
        return self._remaining_reported < cost  # conservative reconciliation

    @property
    def exhausted(self) -> bool:
        with self._lock:
            return self._exhausted()

    def record_response(self, remaining_header: Any, *, cost: int = 1) -> tuple[int | None, bool]:
        """Reconcile Remaining-Requests; unknown or inconsistent headers tighten."""
        parsed = parse_remaining_header(remaining_header)
        with self._lock:
            if parsed is None:
                self._header_unknown = True
                return self._remaining_reported, True
            previous = self._remaining_reported
            inconsistent = previous is not None and parsed > previous
            if inconsistent:
                self._header_inconsistent = True
            if previous is not None and parsed < previous - cost:
                # The provider reports consumption outside this adapter; that
                # allowance is gone for this account, not merely deferred.
                self._external_consumption += previous - cost - parsed
            self._remaining_reported = parsed if previous is None else min(previous, parsed)
            return self._remaining_reported, inconsistent or self._header_unknown

    def record_failure(self, kind: str) -> None:
        with self._lock:
            self._error_counts[kind] = self._error_counts.get(kind, 0) + 1

    def record_refusal(self, code: str) -> None:
        """Record a refusal once, for auditable reporting without duplication."""
        with self._lock:
            if code not in self._refusals:
                self._refusals.append(code)

    def store(self, fingerprint: str, result: FetchResult) -> None:
        with self._lock:
            now = self._clock()
            if len(self._cache) >= self.config.cache_max_entries:
                del self._cache[next(iter(self._cache))]
            if len(self._seen) >= 256:
                del self._seen[next(iter(self._seen))]
            self._cache[fingerprint] = (now, result)
            self._seen[fingerprint] = (now, result)

    def report(self) -> dict[str, Any]:
        with self._lock:
            remaining = self.config.monthly_request_ceiling - self._count
            if self._remaining_reported is not None:
                remaining = min(remaining, self._remaining_reported)
            return {
                "scope": "shared_monthly_in_memory",
                "restart_safe": False,
                "requests_consumed": self._count,
                "monthly_ceiling": self.config.monthly_request_ceiling,
                "remaining_estimated": remaining,
                "remaining_reported": self._remaining_reported,
                "header_unknown": self._header_unknown,
                "header_inconsistent": self._header_inconsistent,
                "external_consumption": self._external_consumption,
                "rate_limit_per_minute": self.config.rate_limit_per_minute,
                "min_request_interval_seconds": self.config.min_request_interval_seconds,
                "cache_ttl_seconds": self.config.cache_ttl_seconds,
                "force_refresh_enabled": self.config.force_refresh_enabled,
                "forced_refresh_cost": self.config.forced_refresh_cost,
                "cache_entries": len(self._cache),
                "deduplicated_requests": len(self._seen),
                "cache_hits": self._cache_hits,
                "dedup_hits": self._dedup_hits,
                "exhausted": self._exhausted(),
                "refusals": list(self._refusals),
                "error_counts": dict(self._error_counts),
                "requires_durable_quota": REQUIRES_DURABLE_QUOTA,
                "contains_secret": False,
            }


# ---------------------------------------------------------------------------
# Transport: allowlisted HTTPS, header-only credential, no live by default
# ---------------------------------------------------------------------------
@dataclass(frozen=True, slots=True)
class TransportRequest:
    endpoint: str
    path: str
    params: tuple[tuple[str, str], ...]
    timeout: ClientTimeout
    capability: AdapterCapability

    def safe_dict(self) -> dict[str, Any]:
        return {
            "endpoint": self.endpoint, "path": self.path,
            "params": dict(self.params), "timeout": self.timeout.as_tuple(),
            "capability": self.capability.value, "contains_secret": False,
        }


@dataclass(frozen=True, slots=True)
class TransportResponse:
    status_code: int
    body: bytes
    headers: Mapping[str, str] = field(default_factory=dict)
    elapsed_seconds: float = 0.0

    def safe_dict(self) -> dict[str, Any]:
        return {
            "status_code": self.status_code, "body_bytes": len(self.body),
            "headers": {str(k): sanitize_text(v) for k, v in self.headers.items()},
            "elapsed_seconds": round(self.elapsed_seconds, 4),
        }


class Transport(Protocol):
    def request(self, request: TransportRequest) -> TransportResponse: ...


class NoNetworkTransport:
    """Default: refuse before a URL, credential or socket is ever built."""

    def request(self, request: TransportRequest) -> TransportResponse:
        raise TransportBlocked("live transport disabled; inject a deterministic transport")


def http_request_kwargs(request: TransportRequest, secret: Secret) -> dict[str, Any]:
    """Build request kwargs: key in header only, TLS verification, no redirects."""
    return {
        "url": BASE_URL + request.path,  # allowlisted relative path only
        "params": dict(request.params),
        "headers": {
            "Authorization": f"TOKEN={secret.reveal()}",
            "Accept": "application/json",
            "User-Agent": "DIE07A-whoisjson-adapter/1.0",
        },
        "timeout": request.timeout.as_tuple(),
        "verify": True,
        "allow_redirects": False,
    }


class HttpTransport:
    """Full secure transport, but unconstructable until durable quota exists."""

    def __init__(
        self, *, api_key: Secret | None, enable_live: bool = False,
        durable_quota_confirmed: bool = False, http_client: Any = None,
    ) -> None:
        if not enable_live:
            raise TransportBlocked("HttpTransport requires explicit enable_live=True")
        if api_key is None or not isinstance(api_key, Secret):
            raise TransportBlocked("an explicit Secret credential is required")
        if REQUIRES_DURABLE_QUOTA and not (ACCOUNTING_AVAILABLE and durable_quota_confirmed):
            raise TransportBlocked(
                "live transport blocked: restart-safe durable quota accounting "
                "backend is unavailable"
            )
        self._api_key = api_key
        self._client = http_client

    def request(self, request: TransportRequest) -> TransportResponse:
        kwargs = http_request_kwargs(request, self._api_key)
        client = self._client
        if client is None:  # pragma: no cover - only reachable after future authorization
            import requests

            client = requests
        started = time.monotonic()
        try:
            response = client.get(**kwargs)
        except Exception as exc:
            name = type(exc).__name__
            if "Timeout" in name:
                raise TimeoutErrorFromProvider("provider request timed out") from None
            raise TransportFailure(f"provider transport failed ({sanitize_text(name)})") from None
        body = bytes(response.content)[: MAX_PAYLOAD_BYTES + 1]
        headers = {str(k).lower(): str(v) for k, v in dict(response.headers).items()}
        return TransportResponse(
            int(response.status_code), body, headers, time.monotonic() - started
        )


# ---------------------------------------------------------------------------
# Adapter
# ---------------------------------------------------------------------------
class WhoisJsonFallbackAdapter:
    """Conditional, policy-gated fallback adapter. Offline by default."""

    def __init__(
        self, *, api_key: Secret | None = None, transport: Transport | None = None,
        allow_live_transport: bool = False, environment: str = "production",
        policy_registry: Any = None, quotas: QuotaConfig | None = None,
        clock: Callable[[], float] = time.time,
        enable_conditional_dns: bool = True,
        enable_certificate_fallback: bool = False,
        enable_whois_fallback: bool = False,
        durable_quota_confirmed: bool = False,
        owner_authorization: str | None = None,
        runtime_mode: Any = None,
        accountant: Any | None = None,
        database_url: str | None = None,
        accounting_config: Any | None = None,
        organization_id: str | None = None,
        investigation_id: str | None = None,
        account_request_ceiling: int = DEFAULT_ACCOUNT_REQUEST_CEILING,
        require_activation_gate: bool = False,
        secure_transport: bool | None = None,
        cancellation_token: CancellationToken | None = None,
    ) -> None:
        self._api_key = api_key
        self.environment = str(environment).strip().lower()
        self._registry = policy_registry
        if self._registry is None and POLICY_AVAILABLE and _PolicyRegistry is not None:
            self._registry = _PolicyRegistry()
        self.quotas = quotas or QuotaConfig()
        self.ledger = QuotaLedger(self.quotas, clock)
        self._clock = clock
        self.enable_conditional_dns = bool(enable_conditional_dns)
        self.enable_certificate_fallback = bool(enable_certificate_fallback)
        if transport is not None:
            self._transport = transport
            self.mode = "injected_transport"
        elif allow_live_transport:
            self._transport = HttpTransport(
                api_key=api_key, enable_live=True,
                durable_quota_confirmed=durable_quota_confirmed,
            )
            self.mode = "live_transport"  # unreachable while durable quota is absent
        else:
            self._transport = NoNetworkTransport()
            self.mode = "offline_no_network"

        self._owner_authorization = owner_authorization
        self._runtime_mode = runtime_mode
        self._runtime_classification = classify_runtime_for_gate(runtime_mode, self.environment)
        self._enable_whois_fallback = bool(enable_whois_fallback)
        self._activation_gate_required = bool(require_activation_gate) or isinstance(
            self._transport, HttpTransport
        )
        self._secure_transport = (
            isinstance(self._transport, HttpTransport)
            if secure_transport is None else bool(secure_transport)
        )
        self._cancel = cancellation_token or CancellationToken()
        self._organization_id = organization_id
        self._investigation_id = investigation_id
        self._last_reservation_id: str | None = None
        self._last_accounting_status: str | None = None
        self._accounting = AccountingSession(
            provider_id=PROVIDER_ID, capability="whois_lookup",
            accountant=accountant, database_url=database_url,
            config=accounting_config, live=isinstance(self._transport, HttpTransport),
            ceiling=account_request_ceiling, clock=clock,
        )
        self._activation = self._evaluate_activation(
            AdapterCapability.WHOIS_FALLBACK, "example.com"
        )

    def _evaluate_activation(
        self, capability: AdapterCapability, domain: str
    ) -> ActivationDecision:
        """All nine gates must pass; injected transports are test-only by default."""
        if not self._activation_gate_required:
            return ActivationDecision(True, "ALLOWED", runtime_mode=self._runtime_classification)
        try:
            clean = self._validate_params(resolve_endpoint(_CAPABILITY_ENDPOINT[capability]),
                                          {"domain": domain})
            scope_ok = bool(clean.get("domain"))
        except (InvalidParameter, EndpointBlocked):
            scope_ok = False
        allowed, _reason, _license_ref = self._permit(capability)
        return evaluate_activation(
            capability_enabled=self._capability_enabled(capability),
            runtime_classification=self._runtime_classification,
            policy_verified=allowed,
            owner_authorized=isinstance(self._owner_authorization, str)
            and bool(self._owner_authorization.strip()),
            credential_valid=isinstance(self._api_key, Secret),
            durable_backend_available=ACCOUNTING_AVAILABLE and self._accounting.durable,
            request_budget_available=not self.ledger.exhausted,
            target_scope_permitted=scope_ok,
            secure_transport=self._secure_transport,
            runtime_mode=self._runtime_classification,
        )

    def _capability_enabled(self, capability: AdapterCapability) -> bool:
        if capability is AdapterCapability.WHOIS_FALLBACK:
            return self._enable_whois_fallback
        if capability is AdapterCapability.CONDITIONAL_DNS:
            return self.enable_conditional_dns
        return self.enable_certificate_fallback

    def __repr__(self) -> str:
        return (
            f"WhoisJsonFallbackAdapter(mode={self.mode}, environment={self.environment}, "
            f"api_key=***REDACTED***)"
        )

    def _permit(self, capability: AdapterCapability) -> tuple[bool, str, str]:
        license_ref = LICENSE_REFERENCE_FALLBACK
        if (not POLICY_AVAILABLE or self._registry is None
                or _PolicyOperation is None or _PolicyEnvironment is None):
            return False, "POLICY_UNAVAILABLE", license_ref
        policy_cap = _POLICY_CAPABILITY.get(capability)
        if policy_cap is None:
            return False, "UNSUPPORTED_CAPABILITY", license_ref
        for policy in self._registry.policies_for(PROVIDER_ID):
            if getattr(policy, "capability", None) is policy_cap:
                if getattr(policy, "license_reference", None):
                    license_ref = str(policy.license_reference)
        try:
            environment = _PolicyEnvironment(self.environment)
            decision = self._registry.permit(
                PROVIDER_ID, policy_cap, _PolicyOperation.COLLECT, environment=environment
            )
        except Exception:
            return False, "POLICY_ERROR", license_ref
        reason = getattr(decision.reason_code, "value", str(decision.reason_code))
        return bool(decision.allow), reason, license_ref

    def _blocked_evidence(
        self, capability: AdapterCapability, domain: str, *, license_reference: str,
        outcome: CollectionOutcome, reasons: Sequence[str], notes: Sequence[str] = (),
    ) -> WhoisJsonEvidence:
        return WhoisJsonEvidence(
            capability=capability,
            source_id=f"{PROVIDER_ID}:{_CAPABILITY_ENDPOINT[capability]}",
            entity=sanitize_text(domain), license_reference=license_reference,
            collection_outcome=outcome,
            collection_time=self._collection_time(self._clock()),
            observed_at=None, observed_at_status=UNKNOWN_TIME,
            failure_reasons=tuple(reasons), notes=tuple(notes),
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
            if not _SAFE_VALUE_RE.fullmatch(text) or not _DOMAIN_RE.fullmatch(text):
                raise InvalidParameter(f"parameter {name!r} has an invalid value")
            clean[name] = text.lower().rstrip(".")
        return clean

    def _fetch(
        self, endpoint_name: str, domain: str, *, force_refresh: bool = False
    ) -> FetchResult:
        endpoint = resolve_endpoint(endpoint_name)
        if force_refresh and not self.quotas.force_refresh_enabled:
            raise ForcedRefreshDisabled(
                "_forceRefresh costs 2 requests and is disabled by default"
            )
        clean_params = self._validate_params(endpoint, {"domain": domain})
        fingerprint = QuotaLedger.fingerprint(endpoint.name, clean_params)
        cached = self.ledger.cache_lookup(fingerprint)
        if cached is not None:
            return cached
        cost = self.ledger.reserve(endpoint, force_refresh=force_refresh)
        now = self._clock()
        self._sequence = getattr(self, "_sequence", 0) + 1
        request_id = f"wj-{self._sequence:04d}-{fingerprint[:8]}"
        request = TransportRequest(
            endpoint=endpoint.name, path=endpoint.path,
            params=tuple(sorted(clean_params.items())), timeout=ClientTimeout(),
            capability=endpoint.capability,
        )
        # The durable reservation is created before any transport object is
        # invoked; the in-process ledger above is only a local rate/TTL gate.
        reservation = self._accounting.reserve(
            target_key=(
                f"{PROVIDER_ID}|{self._organization_id or 'global'}|"
                f"{self._investigation_id or 'none'}|{fingerprint}"
            ),
            organization_id=self._organization_id,
            investigation_id=self._investigation_id,
        )
        reservation_id = getattr(reservation, "reservation_id", None)
        self._last_reservation_id = reservation_id
        # DIE-07C: duplicate reservations are zero-debit and belong to an
        # earlier transport. Never issue a second request.
        if str(getattr(reservation, "reason_code", "")) == "duplicate_request":
            raise DuplicateReservation("duplicate reservation; transport skipped")
        started = now
        remaining_header: Any = None
        try:
            self._cancel.raise_if_cancelled()
            response = self._transport.request(request)
            elapsed = response.elapsed_seconds or (self._clock() - started)
            status = int(response.status_code)
            body = bytes(response.body)
            if len(body) > MAX_PAYLOAD_BYTES:
                self.ledger.record_failure("MALFORMED")
                raise ResponseTooLarge("response exceeded the byte cap", endpoint=endpoint.name)
            if status != 200:
                self.ledger.record_failure("HTTP")
                raise self._classify_status(status, None)
            try:
                payload = json.loads(body.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                self.ledger.record_failure("MALFORMED")
                raise MalformedResponse(
                    "response is not valid JSON", endpoint=endpoint.name
                ) from None
            if not isinstance(payload, dict):
                self.ledger.record_failure("MALFORMED")
                raise MalformedResponse(
                    "response payload is not an object", endpoint=endpoint.name
                )
            headers = dict(response.headers)
            remaining_header = (
                headers.get("remaining-requests") or headers.get("Remaining-Requests")
            )
            self.ledger.record_response(remaining_header, cost=cost)
            payload_status = str(payload.get("status", "")).upper()
            if payload_status in {"ERROR", "FAILED"}:
                self.ledger.record_failure("PROVIDER")
                raise self._classify_status(status, payload)
            try:
                validated = validate_response(
                    endpoint.name, payload,
                    collection_time=self._collection_time(now),
                    query_domain=clean_params.get("domain"),
                )
            except SchemaValidationError as exc:
                self.ledger.record_failure("MALFORMED")
                reasons = "; ".join(exc.reasons)
                raise MalformedResponse(
                    "response failed schema validation: " + sanitize_text(reasons),
                    endpoint=endpoint.name,
                ) from None
        except BaseException as exc:
            final = finalize_from_exception(self._accounting, reservation, exc)
            self._last_accounting_status = status_value(final.status)
            if isinstance(exc, (Cancelled, _IpinfoCancelled)):
                raise
            if isinstance(exc, (ProviderError, BlockedError)):
                raise
            # Transport died or raised an unclassified error: the request may
            # already have been charged, so never claim an uncharged outcome.
            self.ledger.record_failure("TRANSPORT")
            self.ledger.record_response(None, cost=cost)
            if isinstance(exc, Exception):
                raise TransportFailure("provider transport failed") from None
            raise
        # A valid response only exists after schema validation; the provider's
        # own Remaining-Requests value reconciles the durable allowance.
        parsed_remaining = parse_remaining_header(remaining_header)
        conservative = max(0, int(self.ledger.report()["remaining_estimated"]))
        remaining_for_backend = (
            conservative if parsed_remaining is None or self.ledger._header_inconsistent
            else min(parsed_remaining, conservative)
        )
        final = self._accounting.finalize(
            reservation, status=accounting_status("SUCCESS"),
            provider_remaining=remaining_for_backend,
        )
        self._last_accounting_status = status_value(final.status)
        result = FetchResult(
            endpoint=endpoint.name, validated=validated,
            metadata=RequestMetadata(
                request_id=request_id, endpoint=endpoint.name,
                params=tuple(sorted(clean_params.items())), estimated_cost=cost,
                actual_cost=cost, created_at=now, status_code=status,
                remaining_requests=str(remaining_header) if remaining_header is not None else None,
                elapsed_seconds=float(elapsed),
                reservation_id=reservation_id,
                accounting_status=self._last_accounting_status,
                durable_quota=self._accounting.durable,
            ),
            raw_sha256=hashlib.sha256(body).hexdigest(), cost_charged=cost,
        )
        self.ledger.store(fingerprint, result)
        return result

    def _classify_status(self, status: int, payload: Mapping[str, Any] | None) -> ProviderError:
        body = payload or {}
        text = str(body.get("message", body.get("error", "")))
        code = str(body.get("code", "")).upper()
        detail = sanitize_text(text or "provider request failed", self._api_key)
        if status in (401, 403) or "AUTH" in code:
            return AuthenticationError(detail)
        if status == 429 or "RATE" in code:
            return RateLimitError(detail)
        if status == 402 or "CREDIT" in code or "BALANCE" in code:
            return InsufficientCreditsError(detail)
        if status == 400 or "MALFORM" in code:
            return MalformedResponse(detail)
        return ProviderError(detail)

    @staticmethod
    def _collection_time(epoch: float) -> str:
        return datetime.fromtimestamp(epoch, tz=timezone.utc).isoformat().replace("+00:00", "Z")

    def _collect(
        self, capability: AdapterCapability, domain: str, *, rdap_result: Any = None,
        corroboration_requested: bool = False, permitted_investigation: bool = False,
        force_refresh: bool = False,
    ) -> WhoisJsonEvidence:
        if capability is AdapterCapability.CONDITIONAL_DNS and not self.enable_conditional_dns:
            return self._blocked_evidence(
                capability, domain, license_reference=LICENSE_REFERENCE_FALLBACK,
                outcome=CollectionOutcome.BLOCKED_CAPABILITY,
                reasons=("CONDITIONAL_DNS_DISABLED",),
            )
        if (capability is AdapterCapability.CERTIFICATE_FALLBACK
                and not self.enable_certificate_fallback):
            return self._blocked_evidence(
                capability, domain, license_reference=LICENSE_REFERENCE_FALLBACK,
                outcome=CollectionOutcome.BLOCKED_CAPABILITY,
                reasons=("CERTIFICATE_FALLBACK_DISABLED",),
                notes=("CACHED_PROVIDER_CERT_DOES_NOT_PROVE_CURRENT_LIVE_HTTPS",),
            )
        activation = self._evaluate_activation(capability, domain)
        if not activation.allowed:
            self._activation = activation
            return self._blocked_evidence(
                capability, domain, license_reference=LICENSE_REFERENCE_FALLBACK,
                outcome=CollectionOutcome.BLOCKED_ACTIVATION,
                reasons=(activation.reason_code,),
            )
        decision = should_query_whoisjson(
            rdap_result, corroboration_requested=corroboration_requested,
            permitted_investigation=permitted_investigation,
        )
        if not decision.should_query:
            return self._blocked_evidence(
                capability, domain, license_reference=LICENSE_REFERENCE_FALLBACK,
                outcome=CollectionOutcome.NOT_REQUESTED,
                reasons=(), notes=(decision.reason.value,),
            )
        allowed, reason, license_ref = self._permit(capability)
        if not allowed:
            return self._blocked_evidence(
                capability, domain, license_reference=license_ref,
                outcome=CollectionOutcome.BLOCKED_POLICY,
                reasons=(f"POLICY_{reason}",),
            )
        blocked: Mapping[type[Exception], tuple[CollectionOutcome, str]] = {
            QuotaExhausted: (CollectionOutcome.BLOCKED_QUOTA, "QUOTA_EXHAUSTED"),
            RateLimitExceeded: (CollectionOutcome.BLOCKED_RATE_LIMIT, "RATE_LIMIT"),
            TransportBlocked: (CollectionOutcome.BLOCKED_TRANSPORT, "LIVE_TRANSPORT_DISABLED"),
            ForcedRefreshDisabled: (CollectionOutcome.BLOCKED_CAPABILITY, "FORCED_REFRESH_DISABLED"),
            EndpointBlocked: (CollectionOutcome.BLOCKED_CAPABILITY, "ENDPOINT_BLOCKED"),
            InvalidParameter: (CollectionOutcome.BLOCKED_CAPABILITY, "INVALID_PARAMETER"),
            Cancelled: (CollectionOutcome.BLOCKED_ACTIVATION, "CANCELLED"),
            _IpinfoCancelled: (CollectionOutcome.BLOCKED_ACTIVATION, "CANCELLED"),
            AccountingUnavailable: (CollectionOutcome.BLOCKED_ACTIVATION,
                                    "DURABLE_QUOTA_UNAVAILABLE"),
            QuotaDenied: (CollectionOutcome.BLOCKED_QUOTA, "DURABLE_QUOTA_EXHAUSTED"),
            DuplicateReservation: (CollectionOutcome.BLOCKED_QUOTA, "DUPLICATE_RESERVATION"),
        }
        try:
            result = self._fetch(
                _CAPABILITY_ENDPOINT[capability], domain, force_refresh=force_refresh
            )
        except tuple(blocked) as exc:
            outcome, code = blocked[type(exc)]
            self.ledger.record_refusal(code)
            return self._blocked_evidence(
                capability, domain, license_reference=license_ref,
                outcome=outcome, reasons=(code,),
            )
        except ProviderError as exc:
            self.ledger.record_failure(exc.kind)
            return self._blocked_evidence(
                capability, domain, license_reference=license_ref,
                outcome=CollectionOutcome.FAILURE,
                reasons=(f"FAILURE_{exc.kind}",),
            )
        evidence = evidence_from_observation(
            capability, result.endpoint, result.validated,
            license_reference=license_ref,
            request_id=result.metadata.request_id,
            raw_sha256=result.raw_sha256,
            from_cache=result.from_cache, dedup_hit=result.dedup_hit,
            cache_age_seconds=result.cache_age_seconds, cost_charged=result.cost_charged,
        )
        if capability is AdapterCapability.CERTIFICATE_FALLBACK:
            evidence = replace(
                evidence,
                notes=(*evidence.notes, "CACHED_PROVIDER_CERT_DOES_NOT_PROVE_CURRENT_LIVE_HTTPS"),
            )
        return evidence

    def collect_whois(
        self, domain: str, *, rdap_result: Any = None,
        corroboration_requested: bool = False, permitted_investigation: bool = False,
        force_refresh: bool = False,
    ) -> WhoisJsonEvidence:
        """WHOIS fallback; RDAP remains primary and no value is overwritten."""
        return self._collect(
            AdapterCapability.WHOIS_FALLBACK, domain, rdap_result=rdap_result,
            corroboration_requested=corroboration_requested,
            permitted_investigation=permitted_investigation, force_refresh=force_refresh,
        )

    def collect_dns(
        self, domain: str, *, rdap_result: Any = None,
        corroboration_requested: bool = False, permitted_investigation: bool = False,
        force_refresh: bool = False,
    ) -> WhoisJsonEvidence:
        """Conditional DNS enrichment (policy-gated; currently no registry grant)."""
        return self._collect(
            AdapterCapability.CONDITIONAL_DNS, domain, rdap_result=rdap_result,
            corroboration_requested=corroboration_requested,
            permitted_investigation=permitted_investigation, force_refresh=force_refresh,
        )

    def collect_certificate(
        self, domain: str, *, corroboration_requested: bool = False,
        permitted_investigation: bool = False, force_refresh: bool = False,
    ) -> WhoisJsonEvidence:
        """Optional certificate fallback, disabled by default and never a live proof."""
        return self._collect(
            AdapterCapability.CERTIFICATE_FALLBACK, domain,
            corroboration_requested=corroboration_requested,
            permitted_investigation=permitted_investigation, force_refresh=force_refresh,
        )

    def safe_report(self) -> dict[str, Any]:
        """Auditable state with no credential, key-bearing URL or raw body."""
        return {
            "policy_version": POLICY_VERSION,
            "policy_available": POLICY_AVAILABLE,
            "mode": self.mode,
            "environment": self.environment,
            "api_key": "***REDACTED***",
            "requires_durable_quota": REQUIRES_DURABLE_QUOTA,
            "durable_quota_available": ACCOUNTING_AVAILABLE and self._accounting.durable,
            "accounting_available": ACCOUNTING_AVAILABLE,
            "activation": self._activation.as_dict(),
            "last_reservation_id": self._last_reservation_id,
            "last_accounting_status": self._last_accounting_status,
            "accounting": self._accounting.report(),
            "live_requests": 0 if self.mode == "offline_no_network" else None,
            "capabilities": {
                "whois_fallback": self._enable_whois_fallback,
                "conditional_dns": self.enable_conditional_dns,
                "certificate_fallback": self.enable_certificate_fallback,
                "active_subdomain_enumeration": False,
                "reverse_whois": False,
                "email_intelligence": False,
                "monitoring": False,
            },
            "ledger": self.ledger.report(),
            "contains_secret": False,
        }

    def close(self) -> None:
        """Release an owned durable backend; injected backends stay owned."""
        self._accounting.close()


__all__ = [
    "ALLOWED_ENDPOINTS", "BASE_URL", "CACHE_TTL_SECONDS", "DURABLE_QUOTA_AVAILABLE",
    "ENV_KEY_NAME", "FORCED_REFRESH_COST", "FORCED_REFRESH_ENABLED",
    "IMPORTANT_REGISTRATION_FIELDS", "LICENSE_REFERENCE_FALLBACK", "MONTHLY_REQUEST_CEILING",
    "MIN_REQUEST_INTERVAL_SECONDS", "POLICY_AVAILABLE", "POLICY_VERSION", "PROVENANCE",
    "RATE_LIMIT_PER_MINUTE", "REQUIRES_DURABLE_QUOTA", "THREAT_VERDICT",
    "AdapterCapability", "AdapterError", "AuthenticationError", "BlockedError",
    "ClientTimeout", "CollectionOutcome", "Conflict", "DnsSemantics",
    "Endpoint", "EndpointBlocked", "FallbackDecision", "FallbackReason",
    "FetchResult", "ForcedRefreshDisabled", "HttpTransport", "InsufficientCreditsError",
    "InvalidParameter", "MalformedResponse", "MergedRegistration", "NoNetworkTransport",
    "PolicyDenied", "ProviderError", "QuotaConfig", "QuotaExhausted", "QuotaLedger",
    "RateLimitError", "RateLimitExceeded", "RequestMetadata", "ResponseTooLarge",
    "SchemaValidationError", "Secret", "TimeoutErrorFromProvider", "Transport",
    "TransportBlocked", "TransportFailure", "TransportRequest", "TransportResponse",
    "ValidatedObservation", "WhoisJsonEvidence", "WhoisJsonFallbackAdapter",
    "dns_semantics_for", "evidence_from_observation", "http_request_kwargs",
    "load_api_key", "merge_registration", "normalize_timestamp", "redaction_signal",
    "resolve_endpoint", "sanitize_payload", "sanitize_text", "should_query_whoisjson",
    "validate_response", "ACCOUNTING_AVAILABLE", "Cancelled", "ActivationDecision",
]
