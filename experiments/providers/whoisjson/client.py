"""Bounded experimental WhoisJSON client (DIE-05B-R).

Safety properties are enforced in code, not only documented:

* the only credential read is ``WHOISJSON_API_KEY`` (env or an explicit path);
  it is sent in the ``Authorization: TOKEN=...`` header and never in a URL;
* endpoints are allowlisted, and an unknown endpoint blocks before transport;
* no live network by default -- a live transport needs an explicit opt-in;
* TLS verification, strict timeouts, a response byte cap, schema validation and
  classified, sanitized errors;
* one attempt only, no automatic retry;
* a hard request ceiling (60) checked before every transport call, plus a
  20/minute pace, bounded cache/dedup and a request ledger.

Nothing here is imported by production code. Tests inject a deterministic
transport. ``_forceRefresh`` is deliberately not an allowed parameter: it costs
2 requests and is not justified for this experiment.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Protocol

POLICY_VERSION = "wj-experimental-client-v1"
PRODUCTION_EQUIVALENT = False
BASE_URL = "https://whoisjson.com/api/v1"
ENV_KEY_NAME = "WHOISJSON_API_KEY"
MAX_REQUESTS_PER_RUN = 60
MAX_PAYLOAD_BYTES = 1_000_000
CACHE_MAX_ENTRIES = 64
CACHE_TTL_SECONDS = 3 * 3600.0  # matches the provider's documented 3h cache
MIN_REQUEST_INTERVAL_SECONDS = 3.1  # <= 20 requests/minute
CREDENTIAL_PATH_MAX_BYTES = 64 * 1024
MAX_STRING_CHARS = 512
MAX_NESTING_DEPTH = 8

_KEY_LINE_RE = re.compile(r"^WHOISJSON_API_KEY\s*=\s*(.*)$")
_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9.\-]{0,251}[A-Za-z0-9])?$")
_SAFE_VALUE_RE = re.compile(r"^[A-Za-z0-9._\-]{1,253}$")
_SECRET_QUERY_RE = re.compile(
    r"(?i)(api[_-]?key|token|secret|password|authorization)"
    r"(\s*=\s*|\s*:\s*)(?!\[REDACTED\])[^\s&,'\"]+(?=[&,'\"\s]|$)"
)
_BEARER_RE = re.compile(r"(?i)(?:bearer|token=)\s*[A-Za-z0-9._\-]+")

# Keys carrying personal registrant data or credentials are dropped before a
# payload is validated or retained. Only their absence is counted.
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
_ALLOWED_PROVENANCE = frozenset({
    "PROVIDER_REPORTED", "DIRECT_OBSERVATION", "INFERRED", "UNKNOWN",
})
_ALLOWED_SCOPE = frozenset({"DOMAIN", "HOST", "ZONE", "URL", "WILDCARD", "UNKNOWN"})
THREAT_VERDICT = "NO_THREAT_VERDICT"


class CredentialError(RuntimeError):
    """Credential loading failed; the message never contains a secret value."""


class EndpointError(RuntimeError):
    """Endpoint policy failure (blocked before any request)."""


class EndpointBlocked(EndpointError):
    """The endpoint is unknown or is not an allowlisted relative HTTPS path."""


class RequestBlocked(RuntimeError):
    """A request was refused before transport."""


class InvalidParameter(RequestBlocked):
    """A parameter is not on the endpoint allowlist or is malformed."""


class BudgetExceeded(RequestBlocked):
    """The 60-request experimental ceiling would be breached."""


class WhoisJsonError(RuntimeError):
    """Classified provider error; messages are sanitized and never key-bearing."""

    kind = "PROVIDER_ERROR"

    def __init__(self, message: str, *, endpoint: str = "") -> None:
        self.endpoint = endpoint
        super().__init__(sanitize_text(message))


class AuthenticationError(WhoisJsonError):
    kind = "AUTH"


class RateLimitError(WhoisJsonError):
    kind = "RATE_LIMIT"


class InsufficientCreditsError(WhoisJsonError):
    kind = "INSUFFICIENT_CREDITS"


class MalformedResponse(WhoisJsonError):
    kind = "MALFORMED"


class ResponseTooLarge(MalformedResponse):
    pass


class TimeoutErrorFromProvider(WhoisJsonError):
    kind = "TIMEOUT"


class TransportFailure(WhoisJsonError):
    kind = "TRANSPORT"


class LiveTransportDisabled(RequestBlocked):
    """Live transport is opt-in; replay/fake transports must be injected."""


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
    value = _BEARER_RE.sub("[REDACTED]", value)
    if secret is not None:
        value = value.replace(secret.reveal(), "[REDACTED]")
    return _SECRET_QUERY_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}[REDACTED]", value)


def redaction_signal(payload: Any) -> bool | None:
    """Detect a redaction marker without retaining any registrant value."""
    if not isinstance(payload, Mapping):
        return None
    contacts = payload.get("contacts", payload.get("registrant"))
    if contacts is None:
        return None
    blob = json.dumps(contacts, sort_keys=True, ensure_ascii=False).lower()
    return any(marker in blob for marker in ("redact", "anonym", "privacy"))


def sanitize_payload(payload: Any, *, depth: int = 0, discarded: list[str] | None = None) -> tuple[Any, int]:
    """Return a copy with credentials, personal fields and oversized values removed."""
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


def normalize_timestamp(value: Any) -> tuple[str | None, str | None]:
    """Normalize a provider timestamp; record the timezone assumption explicitly.

    WhoisJSON emits WHOIS-style ``YYYY-MM-DD HH:MM:SS`` values without an
    offset. We normalize to an ISO-8601 ``Z`` string for provenance, but label
    the assumption ``UTC_UNVERIFIED`` rather than claiming a verified offset.
    """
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
    return parsed.astimezone().isoformat().replace("+00:00", "Z"), "EXPLICIT_OFFSET"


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

    def as_dict(self) -> dict[str, float]:
        return {"connect": self.connect, "read": self.read, "total": self.total}


@dataclass(frozen=True, slots=True)
class Endpoint:
    name: str
    path: str
    cost_requests: int = 1
    allowed_params: tuple[str, ...] = ("domain",)
    description: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "path": self.path,
            "cost_requests": self.cost_requests,
            "allowed_params": list(self.allowed_params),
            "description": self.description,
        }


ALLOWED_ENDPOINTS: dict[str, Endpoint] = {
    "whois": Endpoint(
        "whois", "/whois", 1,
        description="Registration data; contacts discarded before validation.",
    ),
    "nslookup": Endpoint(
        "nslookup", "/nslookup", 1,
        description="A/AAAA/MX/NS/TXT/CNAME/SOA/CAA and email-security records.",
    ),
    "ssl_cert_check": Endpoint(
        "ssl_cert_check", "/ssl-cert-check", 1,
        description="TLS certificate issuer/subject/SAN/validity/serial/fingerprint.",
    ),
}


def resolve_endpoint(name: str, allowlist: Mapping[str, Endpoint] | None = None) -> Endpoint:
    """Resolve an allowlisted endpoint with an explicit, positive request cost."""
    endpoints = ALLOWED_ENDPOINTS if allowlist is None else allowlist
    endpoint = endpoints.get(name)
    if endpoint is None or endpoint.name != name:
        raise EndpointBlocked(f"endpoint {sanitize_text(name)!r} is not allowlisted")
    if (isinstance(endpoint.cost_requests, bool)
            or not isinstance(endpoint.cost_requests, int)
            or not 1 <= endpoint.cost_requests <= 2):
        raise EndpointBlocked("endpoint has no explicit bounded request cost")
    path = endpoint.path
    if (not path.startswith("/") or "://" in path or ".." in path or "?" in path
            or "#" in path or "\\" in path
            or not re.fullmatch(r"/[A-Za-z0-9._/\-]*", path)):
        raise EndpointBlocked("endpoint path is not an allowlisted relative HTTPS path")
    return endpoint


def _read_key_from_credential_path(path: str | Path) -> str:
    """Parse only WHOISJSON_API_KEY from an explicitly supplied file."""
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
    """Load only WHOISJSON_API_KEY from env or an explicit credential path."""
    env = os.environ if environ is None else environ
    value = (
        _read_key_from_credential_path(credential_path)
        if credential_path is not None else env.get(ENV_KEY_NAME)
    )
    if value is None or not str(value).strip():
        raise CredentialError(f"{ENV_KEY_NAME} is not set")
    return Secret(str(value).strip())


@dataclass(frozen=True, slots=True)
class ValidatedObservation:
    endpoint: str
    entity: str
    fields: dict[str, Any]
    observation_time: str | None
    collection_time: str | None
    timestamp_assumptions: tuple[str, ...]
    discarded_fields: int
    result_kind: str  # "VALUE", "NO_MATCH", "SERVFAIL"
    dns_status: str | None = None
    redaction_signal: bool | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "endpoint": self.endpoint,
            "entity": self.entity,
            "fields": dict(self.fields),
            "observation_time": self.observation_time,
            "collection_time": self.collection_time,
            "timestamp_assumptions": list(self.timestamp_assumptions),
            "discarded_fields": self.discarded_fields,
            "result_kind": self.result_kind,
            "dns_status": self.dns_status,
            "redaction_signal": self.redaction_signal,
        }


class SchemaValidationError(ValueError):
    """A controlled response does not satisfy the experimental schema."""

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
    """Validate one already-sanitized response object. Fail closed on malformed data.

    ``nslookup`` responses do not carry a domain field, so the queried domain is
    supplied by the caller rather than inferred from response data.
    """
    reasons: list[str] = []
    if not isinstance(payload, Mapping):
        raise SchemaValidationError(("PAYLOAD_NOT_OBJECT",))
    clean, discarded = sanitize_payload(payload)
    assert isinstance(clean, dict)
    entity = str(
        clean.get("name") or clean.get("domain") or query_domain or ""
    ).strip().lower().rstrip(".")
    if not entity or len(entity) > 253 or not _DOMAIN_RE.fullmatch(entity):
        reasons.append("INVALID_ENTITY")
    assumptions: list[str] = []
    fields: dict[str, Any] = {}
    observation_time: str | None = None
    result_kind = "VALUE"
    dns_status: str | None = None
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
                    fields[key] = value
                    assumptions.append(f"{key}:{assumption}")
                    if key == "created":
                        observation_time = ts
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
                    row = {k: item[k] for k in ("exchange", "priority", "tag", "value", "flags")
                           if k in item}
                    if key == "MX" and "exchange" not in row:
                        reasons.append("INVALID_MX_ENTRY")
                    rows.append(row)
                fields[key] = rows
        soa = clean.get("SOA")
        if soa is not None:
            if not isinstance(soa, Mapping):
                reasons.append("INVALID_SOA")
            else:
                fields["SOA"] = {
                    k: soa[k] for k in ("nsname", "hostmaster", "serial", "refresh", "retry", "expire", "minttl")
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
        # TTLs are preserved only when explicitly supplied by the provider.
        ttl = clean.get("ttl") or clean.get("TTL")
        if ttl is not None:
            bounded = _bounded_int(ttl, minimum=0, maximum=2_147_483_647)
            if bounded is None and isinstance(ttl, Mapping):
                fields["ttl"] = {
                    str(k): _bounded_int(v, minimum=0, maximum=2_147_483_647)
                    for k, v in list(ttl.items())[:32]
                }
            elif bounded is not None:
                fields["ttl"] = bounded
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
                    fields[key] = clean[key]
                    assumptions.append(f"{key}:{assumption}")
                    if key in ("valid_from", "not_before") and observation_time is None:
                        observation_time = ts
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
                if isinstance(san, str):
                    entries = [part.strip() for part in san.split(",") if part.strip()]
                else:
                    entries = san if isinstance(san, list) else [san]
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
        endpoint=endpoint,
        entity=entity,
        fields=fields,
        observation_time=observation_time,
        collection_time=collection_time,
        timestamp_assumptions=tuple(dict.fromkeys(assumptions)),
        discarded_fields=discarded,
        result_kind=result_kind,
        dns_status=dns_status,
        redaction_signal=redaction,
    )


@dataclass(frozen=True, slots=True)
class ProvenanceRecord:
    """DIE-03-shaped, non-production evidence metadata for one observation."""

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
    *,
    source_id: str,
    entity: str,
    observation_time: str | None,
    collection_time: str | None,
    provenance: str = "PROVIDER_REPORTED",
    scope: str = "DOMAIN",
    endpoint: str = "",
    mode: str = "replay",
    outcome: str = "SUCCESS",
    payload: Mapping[str, Any] | None = None,
    extra_failure_reasons: Sequence[str] = (),
) -> ProvenanceRecord:
    """Build provenance; invalid metadata becomes explicit failure reasons."""
    reasons: list[str] = []
    if not source_id or not source_id.strip():
        reasons.append("NO_TRACEABLE_SOURCE")
    if not entity or not entity.strip():
        reasons.append("NO_ENTITY")
    if observation_time is None:
        reasons.append("NO_OBSERVATION_TIME")
    if collection_time is None:
        reasons.append("NO_COLLECTION_TIME")
    if provenance not in _ALLOWED_PROVENANCE:
        reasons.append("UNKNOWN_PROVENANCE")
    if scope not in _ALLOWED_SCOPE:
        reasons.append("UNKNOWN_SCOPE")
    if scope not in ("DOMAIN", "HOST", "ZONE"):
        reasons.append("SCOPE_NOT_DOMAIN")
    if outcome.upper() not in ("SUCCESS", "SUCCESS_WITH_VALUE"):
        reasons.append("FAILED_OUTCOME")
    reasons.extend(extra_failure_reasons)
    fingerprint_input = "|".join((source_id, entity, str(observation_time or ""), str(collection_time or "")))
    fingerprint = hashlib.sha256(fingerprint_input.encode("utf-8")).hexdigest()
    if payload is not None:
        fingerprint = hashlib.sha256((fingerprint + repr(sorted(payload.items()))).encode("utf-8")).hexdigest()
    return ProvenanceRecord(
        source_id=sanitize_text(source_id),
        entity=sanitize_text(entity),
        observation_time=observation_time,
        collection_time=collection_time,
        provenance=provenance,
        scope=scope,
        content_fingerprint=fingerprint,
        failure_reasons=tuple(dict.fromkeys(reasons)),
        endpoint=endpoint,
        mode=mode,
    )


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

    def as_dict(self) -> dict[str, Any]:
        return {
            "request_id": self.request_id,
            "endpoint": self.endpoint,
            "params": dict(self.params),
            "estimated_cost": self.estimated_cost,
            "actual_cost": self.actual_cost,
            "created_at": self.created_at,
            "status_code": self.status_code,
            "remaining_requests": self.remaining_requests,
            "elapsed_seconds": round(self.elapsed_seconds, 4),
            "error_kind": self.error_kind,
            "policy_version": POLICY_VERSION,
            "contains_secret": False,
        }


@dataclass(frozen=True, slots=True)
class FetchResult:
    endpoint: str
    validated: ValidatedObservation
    provenance: ProvenanceRecord
    metadata: RequestMetadata
    raw_sha256: str
    from_cache: bool = False
    dedup_hit: bool = False
    cost_charged: int = 0

    def as_dict(self) -> dict[str, Any]:
        return {
            "endpoint": self.endpoint,
            "validated": self.validated.as_dict(),
            "provenance": self.provenance.as_dict(),
            "metadata": self.metadata.as_dict(),
            "raw_sha256": self.raw_sha256,
            "from_cache": self.from_cache,
            "dedup_hit": self.dedup_hit,
            "cost_charged": self.cost_charged,
        }


@dataclass(frozen=True, slots=True)
class TransportRequest:
    endpoint: str
    path: str
    params: tuple[tuple[str, str], ...]
    timeout: ClientTimeout
    method: str = "GET"

    def safe_dict(self) -> dict[str, Any]:
        return {
            "endpoint": self.endpoint,
            "path": self.path,
            "params": dict(self.params),
            "timeout": self.timeout.as_dict(),
            "method": self.method,
            "contains_secret": False,
        }


@dataclass(frozen=True, slots=True)
class TransportResponse:
    status_code: int
    body: bytes
    headers: Mapping[str, str] = field(default_factory=dict)
    elapsed_seconds: float = 0.0

    def safe_dict(self) -> dict[str, Any]:
        return {
            "status_code": self.status_code,
            "body_bytes": len(self.body),
            "headers": {str(k): sanitize_text(v) for k, v in self.headers.items()},
            "elapsed_seconds": round(self.elapsed_seconds, 4),
        }


class Transport(Protocol):
    def request(self, request: TransportRequest) -> TransportResponse: ...


class NoNetworkTransport:
    """Default transport: any live request is blocked before a URL is built."""

    def request(self, request: TransportRequest) -> TransportResponse:
        raise LiveTransportDisabled("live transport disabled; inject a replay/fake transport")


class HttpTransport:
    """Opt-in requests transport. Constructing it requires explicit enable_live."""

    def __init__(
        self,
        *,
        api_key: Secret,
        enable_live: bool,
        min_interval_seconds: float = MIN_REQUEST_INTERVAL_SECONDS,
        sleeper: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if not enable_live:
            raise LiveTransportDisabled("HttpTransport requires enable_live=True")
        if not 0 <= min_interval_seconds <= 60:
            raise ValueError("min_interval_seconds is outside the experimental bound")
        self._api_key = api_key
        self._min_interval = min_interval_seconds
        self._sleep = sleeper
        self._clock = clock
        self._last_request_at: float | None = None

    def request(self, request: TransportRequest) -> TransportResponse:
        import requests  # imported lazily; replay/tests never need it

        now = self._clock()
        if self._last_request_at is not None:
            wait = self._min_interval - (now - self._last_request_at)
            if wait > 0:
                self._sleep(wait)
        self._last_request_at = self._clock()
        # Key goes in the header only, never in the URL.
        url = BASE_URL + request.path
        started = self._clock()
        try:
            response = requests.get(
                url,
                params=dict(request.params),
                headers={
                    "Authorization": f"TOKEN={self._api_key.reveal()}",
                    "Accept": "application/json",
                    "User-Agent": "DIE05BR-experimental/1.0",
                },
                timeout=(request.timeout.connect, request.timeout.read),
                verify=True,
            )
        except requests.exceptions.Timeout:
            raise TimeoutErrorFromProvider("provider request timed out") from None
        except requests.exceptions.RequestException:
            raise TransportFailure("provider transport failed") from None
        body = response.content[: MAX_PAYLOAD_BYTES + 1]
        headers = {str(k).lower(): str(v) for k, v in response.headers.items()}
        return TransportResponse(
            int(response.status_code), body, headers, self._clock() - started
        )


@dataclass(frozen=True, slots=True)
class RequestLedger:
    """Sanitized accounting of provider requests consumed by the run."""

    ceiling: int = MAX_REQUESTS_PER_RUN

    def as_dict(self) -> dict[str, Any]:
        return {"ceiling": self.ceiling, "policy_version": POLICY_VERSION}


@dataclass(slots=True)
class _LedgerState:
    count: int = 0
    requested: int = 0
    cache_hits: int = 0
    dedup_hits: int = 0
    refusals: list[str] = field(default_factory=list)
    error_counts: dict[str, int] = field(default_factory=dict)

    def report(self) -> dict[str, Any]:
        return {
            "requests_consumed": self.count,
            "transport_calls": self.requested,
            "ceiling": MAX_REQUESTS_PER_RUN,
            "cache_hits": self.cache_hits,
            "dedup_hits": self.dedup_hits,
            "refusals": list(self.refusals),
            "error_counts": dict(self.error_counts),
        }


class WhoisJsonClient:
    """Offline-by-default, bounded client. Inject a transport for tests/replay."""

    def __init__(
        self,
        *,
        api_key: Secret | None = None,
        transport: Transport | None = None,
        allowlist: Mapping[str, Endpoint] | None = None,
        clock: Callable[[], float] = time.time,
        max_response_bytes: int = MAX_PAYLOAD_BYTES,
        cache_max_entries: int = CACHE_MAX_ENTRIES,
        cache_ttl_seconds: float = CACHE_TTL_SECONDS,
        request_ceiling: int = MAX_REQUESTS_PER_RUN,
        enable_live_transport: bool = False,
    ) -> None:
        if not 0 < max_response_bytes <= MAX_PAYLOAD_BYTES:
            raise ValueError("max_response_bytes is outside the experimental bound")
        if not 0 <= cache_max_entries <= 256 or cache_ttl_seconds < 0:
            raise ValueError("invalid cache policy")
        if not 1 <= request_ceiling <= MAX_REQUESTS_PER_RUN:
            raise ValueError("request_ceiling is outside the owner-authorized bound")
        self._api_key = api_key
        self._allowlist = dict(ALLOWED_ENDPOINTS if allowlist is None else allowlist)
        self._clock = clock
        self._timeout = ClientTimeout()
        self._max_response_bytes = max_response_bytes
        self._cache_max_entries = cache_max_entries
        self._cache_ttl_seconds = cache_ttl_seconds
        self._ceiling = request_ceiling
        self._ledger = _LedgerState()
        self._cache: dict[str, tuple[float, FetchResult]] = {}
        self._seen: dict[str, FetchResult] = {}
        self._sequence = 0
        self.last_provenance: ProvenanceRecord | None = None
        self.mode = "replay"
        if transport is not None:
            self._transport = transport
        elif enable_live_transport and api_key is not None:
            self._transport = HttpTransport(api_key=api_key, enable_live=True)
            self.mode = "real_bounded"
        else:
            self._transport = NoNetworkTransport()

    def __repr__(self) -> str:
        return (
            f"WhoisJsonClient(endpoints={len(self._allowlist)}, mode={self.mode}, "
            f"api_key=***REDACTED***)"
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
    def _fingerprint(endpoint: str, params: Mapping[str, str]) -> str:
        canonical = endpoint + "|" + "|".join(f"{k}={v}" for k, v in sorted(params.items()))
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    def _classify_status(self, status: int, payload: Mapping[str, Any] | None) -> WhoisJsonError:
        body = payload or {}
        text = str(body.get("message", body.get("error", "")))
        code = str(body.get("code", "")).upper()
        detail = sanitize_text(text or "provider request failed", self._api_key)
        if status in (401, 403) or "AUTH" in code:
            return AuthenticationError(detail, endpoint="")
        if status == 429 or "RATE" in code:
            return RateLimitError(detail, endpoint="")
        if status == 402 or "CREDIT" in code or "BALANCE" in code:
            return InsufficientCreditsError(detail, endpoint="")
        if status == 400 or "MALFORM" in code:
            return MalformedResponse(detail, endpoint="")
        return WhoisJsonError(detail, endpoint="")

    def _fail(self, endpoint: Endpoint, error: WhoisJsonError) -> None:
        self._ledger.error_counts[error.kind] = self._ledger.error_counts.get(error.kind, 0) + 1
        self.last_provenance = make_provenance(
            source_id=f"whoisjson:{endpoint.name}",
            entity="", observation_time=None, collection_time=None,
            endpoint=endpoint.name, mode=self.mode, outcome="FAILED",
            extra_failure_reasons=(f"FAILURE_{error.kind}",),
        )
        raise error

    def fetch(self, endpoint_name: str, *, params: Mapping[str, Any] | None = None) -> FetchResult:
        """Fetch one validated response. One attempt, never retries."""
        try:
            endpoint = resolve_endpoint(endpoint_name, self._allowlist)
        except EndpointBlocked:
            self._ledger.refusals.append("ENDPOINT_BLOCKED")
            raise
        clean_params = self._validate_params(endpoint, params)
        fingerprint = self._fingerprint(endpoint.name, clean_params)
        now = self._clock()

        cached = self._cache.get(fingerprint)
        if cached is not None:
            if now - cached[0] <= self._cache_ttl_seconds:
                self._ledger.cache_hits += 1
                return replace(cached[1], from_cache=True, dedup_hit=False)
            del self._cache[fingerprint]
        if fingerprint in self._seen:
            self._ledger.dedup_hits += 1
            return replace(self._seen[fingerprint], from_cache=False, dedup_hit=True)

        if isinstance(self._transport, NoNetworkTransport):
            self._ledger.refusals.append("LIVE_TRANSPORT_DISABLED")
            raise LiveTransportDisabled("live transport disabled; inject a replay/fake transport")
        if self._ledger.requested >= self._ceiling:
            self._ledger.refusals.append("REQUEST_CEILING")
            raise BudgetExceeded(f"experimental request ceiling ({self._ceiling}) reached")

        cost = int(endpoint.cost_requests)
        self._sequence += 1
        self._ledger.requested += 1
        request_id = f"wj-{self._sequence:04d}-{fingerprint[:8]}"
        request = TransportRequest(
            endpoint=endpoint.name, path=endpoint.path,
            params=tuple(sorted(clean_params.items())), timeout=self._timeout,
        )
        started = now
        try:
            response = self._transport.request(request)
        except WhoisJsonError as exc:
            self._fail(endpoint, exc)
            raise  # pragma: no cover
        except TimeoutError:
            self._fail(endpoint, TimeoutErrorFromProvider("provider request timed out", endpoint=endpoint.name))
            raise  # pragma: no cover
        except Exception:
            self._fail(endpoint, TransportFailure("provider transport failed", endpoint=endpoint.name))
            raise  # pragma: no cover

        elapsed = response.elapsed_seconds or (self._clock() - started)
        status = response.status_code
        if len(response.body) > self._max_response_bytes:
            self._fail(endpoint, ResponseTooLarge("response exceeded the byte cap", endpoint=endpoint.name))
        if status != 200:
            self._fail(endpoint, self._classify_status(status, None))
        try:
            payload = json.loads(response.body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._fail(endpoint, MalformedResponse("response is not valid JSON", endpoint=endpoint.name))
            raise  # pragma: no cover
        if not isinstance(payload, dict):
            self._fail(endpoint, MalformedResponse("response payload is not an object", endpoint=endpoint.name))
        payload_status = str(payload.get("status", "")).upper()
        if payload_status in {"ERROR", "FAILED"}:
            self._fail(endpoint, self._classify_status(status, payload))
        try:
            validated = validate_response(
                endpoint.name, payload,
                collection_time=self._collection_time(now),
                query_domain=clean_params.get("domain"),
            )
        except SchemaValidationError as exc:
            self._fail(endpoint, MalformedResponse("; ".join(exc.reasons), endpoint=endpoint.name))
            raise  # pragma: no cover

        self._ledger.count += cost
        collection_time = validated.collection_time or ""
        provenance = make_provenance(
            source_id=f"whoisjson:{endpoint.name}",
            entity=validated.entity,
            observation_time=validated.observation_time,
            collection_time=collection_time,
            endpoint=endpoint.name, mode=self.mode,
            payload=validated.fields,
        )
        self.last_provenance = provenance
        remaining = response.headers.get("remaining-requests")
        result = FetchResult(
            endpoint=endpoint.name,
            validated=validated,
            provenance=provenance,
            metadata=RequestMetadata(
                request_id=request_id, endpoint=endpoint.name,
                params=tuple(sorted(clean_params.items())),
                estimated_cost=cost, actual_cost=cost, created_at=now,
                status_code=status,
                remaining_requests=sanitize_text(remaining) if remaining else None,
                elapsed_seconds=float(elapsed), error_kind=None,
            ),
            raw_sha256=hashlib.sha256(response.body).hexdigest(),
            cost_charged=cost,
        )
        self._seen[fingerprint] = result
        if endpoint.name in ("whois", "nslookup", "ssl_cert_check"):
            if len(self._cache) >= self._cache_max_entries:
                del self._cache[next(iter(self._cache))]
            self._cache[fingerprint] = (now, result)
        return result

    @staticmethod
    def _collection_time(epoch: float) -> str:
        return datetime.fromtimestamp(epoch, tz=timezone.utc).isoformat().replace("+00:00", "Z")

    def safe_report(self) -> dict[str, Any]:
        """Auditable state with no credential, key-bearing URL or raw body."""
        return {
            "policy_version": POLICY_VERSION,
            "production_equivalent": PRODUCTION_EQUIVALENT,
            "mode": self.mode,
            "api_key": "***REDACTED***",
            "cache_entries": len(self._cache),
            "deduplicated_requests": len(self._seen),
            "endpoints": sorted(self._allowlist),
            "ledger": self._ledger.report(),
            "contains_secret": False,
        }


__all__ = [
    "POLICY_VERSION", "PRODUCTION_EQUIVALENT", "BASE_URL", "ENV_KEY_NAME",
    "MAX_REQUESTS_PER_RUN", "MAX_PAYLOAD_BYTES", "THREAT_VERDICT",
    "CredentialError", "EndpointError", "EndpointBlocked", "RequestBlocked",
    "InvalidParameter", "BudgetExceeded", "WhoisJsonError", "AuthenticationError",
    "RateLimitError", "InsufficientCreditsError", "MalformedResponse",
    "ResponseTooLarge", "TimeoutErrorFromProvider", "TransportFailure",
    "LiveTransportDisabled", "Secret", "sanitize_text", "sanitize_payload",
    "normalize_timestamp", "redaction_signal", "ClientTimeout", "Endpoint", "ALLOWED_ENDPOINTS",
    "resolve_endpoint", "load_api_key", "ValidatedObservation",
    "SchemaValidationError", "validate_response", "ProvenanceRecord",
    "make_provenance", "RequestMetadata", "FetchResult", "TransportRequest",
    "TransportResponse", "Transport", "NoNetworkTransport", "HttpTransport",
    "RequestLedger", "WhoisJsonClient",
]
