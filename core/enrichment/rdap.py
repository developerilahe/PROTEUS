"""Native RDAP collection with explicit outcome, provenance and precision.

The public lookup helpers keep returning the legacy :class:`LookupResult`
shapes. The richer evidence objects returned by ``collect_domain_evidence`` and
``collect_network_evidence`` are subclasses of the legacy models, so existing
consumers keep working while the additional fields are available to callers
that ask for them. No registrant personal data is copied out of RDAP payloads.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from ipaddress import IPv4Address, IPv6Address, ip_address
from typing import Generic, TypeVar
from urllib.error import HTTPError
from urllib.parse import quote, urlsplit

from .cache import EnrichmentCache, cached_lookup
from .http import checked_now, fetch_json, lookup_error
from .models import LookupResult, LookupStatus, NetworkRegistration, Registration
from .names import ascii_hostname


_BOOTSTRAP = "rdap.org"
_DATE_ONLY = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_REDACTED = ("redacted", "redact for privacy", "not disclosed", "withheld")
T = TypeVar("T")


class RdapOutcome(str, Enum):
    """A finer-grained collection outcome than the shared lookup status."""

    FOUND = "found"
    AUTHORITATIVE_NOT_FOUND = "authoritative_not_found"
    BOOTSTRAP_UNAVAILABLE = "bootstrap_unavailable"
    UNSUPPORTED_TLD = "unsupported_tld"
    RATE_LIMITED = "rate_limited"
    OUTAGE = "outage"
    ACCESS_RESTRICTED = "access_restricted"
    TIMEOUT = "timeout"
    MALFORMED_RESPONSE = "malformed_response"
    MISSING_FIELD = "missing_field"
    REDACTED_FIELD = "redacted_field"


@dataclass(frozen=True)
class RdapDate:
    """An RDAP timestamp with its original precision and timezone intent.

    ``raw`` is never truncated. ``normalized`` is UTC and timezone-aware, but a
    date-only source is still marked ``date_only`` so it cannot be mistaken for
    an exact instant; a timestamp without an offset is marked ``assumed_utc``.
    """

    raw: str
    normalized: str | None = None
    date_only: bool = False
    assumed_utc: bool = False


@dataclass(frozen=True)
class RdapEvent:
    action: str
    date: RdapDate | None


@dataclass(frozen=True)
class RdapRedaction:
    name: str | None = None
    redaction_type: str | None = None
    method: str | None = None
    reason: str | None = None


@dataclass(frozen=True)
class RdapSecureDns:
    zone_signed: bool | None = None
    delegation_signed: bool | None = None
    max_sig_life: int | None = None
    key_algorithms: tuple[int, ...] = ()


@dataclass(frozen=True)
class DomainRegistrationEvidence(Registration):
    registrar_handle: str | None = None
    registrar_iana_id: str | None = None
    registration: RdapDate | None = None
    expiration: RdapDate | None = None
    last_changed: RdapDate | None = None
    events: tuple[RdapEvent, ...] = ()
    dnssec_algorithms: tuple[int, ...] = ()
    secure_dns: RdapSecureDns | None = None
    redactions: tuple[RdapRedaction, ...] = ()
    redacted_fields: tuple[str, ...] = ()
    missing_fields: tuple[str, ...] = ()
    source_registry: str | None = None
    collected_at: str | None = None


@dataclass(frozen=True)
class NetworkRegistrationEvidence(NetworkRegistration):
    redactions: tuple[RdapRedaction, ...] = ()
    missing_fields: tuple[str, ...] = ()
    source_registry: str | None = None
    collected_at: str | None = None

    @property
    def asn(self) -> None:
        """An IP network handle or name is never an ASN."""
        return None


@dataclass(frozen=True)
class RdapAttempt(Generic[T]):
    """One RDAP attempt, retaining the exact failure class and timestamp."""

    status: LookupStatus
    outcome: RdapOutcome
    data: T | None = None
    source: str | None = None
    checked_at: str | None = None
    detail: str | None = None
    http_status: int | None = None
    retry_after_seconds: int | None = None

    def as_lookup_result(self) -> LookupResult[T]:
        return LookupResult(
            self.status,
            data=self.data,
            source=self.source,
            checked_at=self.checked_at,
            detail=self.detail,
            http_status=self.http_status,
            retry_after_seconds=self.retry_after_seconds,
        )


@dataclass(frozen=True)
class DateDisagreement:
    """Two date observations kept side by side, never reconciled into one."""

    classification: str
    observations: tuple[tuple[str, str], ...]
    delta_seconds: float | None = None
    note: str = ""
    resolved: bool = False


def _text(value: object) -> str | None:
    if isinstance(value, str):
        return value.strip() or None
    return None


def _is_redacted(value: str | None) -> bool:
    return value is not None and any(marker in value.lower() for marker in _REDACTED)


def _parse_date(value: object) -> RdapDate | None:
    raw = _text(value)
    if raw is None:
        return None
    date_only = bool(_DATE_ONLY.fullmatch(raw))
    try:
        parsed = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return RdapDate(raw=raw)
    assumed_utc = parsed.tzinfo is None
    if assumed_utc:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return RdapDate(
        raw=raw,
        normalized=parsed.astimezone(timezone.utc).isoformat(),
        date_only=date_only,
        assumed_utc=assumed_utc,
    )


def _objects(payload: dict, field: str) -> list[dict]:
    items = payload.get(field, [])
    if not isinstance(items, list) or any(not isinstance(item, dict) for item in items):
        raise ValueError(f"Invalid RDAP {field} array")
    return items


def _redactions(payload: dict) -> tuple[RdapRedaction, ...]:
    records = []
    for item in _objects(payload, "redacted"):
        records.append(RdapRedaction(
            name=_text(item.get("name")),
            redaction_type=_text(item.get("type")),
            method=_text(item.get("method")),
            reason=_text(item.get("reason")),
        ))
    return tuple(records)


def _registrar(payload: dict, missing: list[str], redacted: list[str]) -> tuple[str | None, str | None, str | None]:
    """Read only the registrar entity; registrant/admin cards are ignored."""
    for entity in _objects(payload, "entities"):
        roles = entity.get("roles")
        if not isinstance(roles, list) or "registrar" not in roles:
            continue
        name = handle = iana_id = None
        for identifier in entity.get("publicIds") or ():
            if isinstance(identifier, dict) and _text(identifier.get("type")) == "IANA Registrar ID":
                iana_id = _text(identifier.get("identifier"))
        card = entity.get("vcardArray")
        if isinstance(card, list) and len(card) == 2 and isinstance(card[1], list):
            for item in card[1]:
                if isinstance(item, list) and len(item) >= 4 and item[0] == "fn":
                    name = _text(item[3])
                    if _is_redacted(name):
                        redacted.append("registrar.name")
                        name = None
                    break
        handle = _text(entity.get("handle"))
        if name is None and handle is None and iana_id is None:
            missing.append("registrar")
        return name, handle or iana_id, iana_id
    missing.append("registrar")
    return None, None, None


def _dnssec(payload: dict) -> tuple[tuple[int, ...], RdapSecureDns | None]:
    algorithms: list[int] = []
    for value in payload.get("dnssec") or ():
        if isinstance(value, bool) or not isinstance(value, int):
            raise ValueError("Invalid RDAP dnssec array")
        algorithms.append(value)
    secure = payload.get("secureDNS")
    if secure is None:
        return tuple(dict.fromkeys(algorithms)), None
    if not isinstance(secure, dict):
        raise ValueError("Invalid RDAP secureDNS object")
    keys: list[int] = []
    for key in _objects(secure, "keyData"):
        value = key.get("algorithm")
        if isinstance(value, bool) or not isinstance(value, int):
            raise ValueError("Invalid RDAP keyData algorithm")
        keys.append(value)
    zone = secure.get("zoneSigned")
    delegation = secure.get("delegationSigned")
    if zone is not None and not isinstance(zone, bool):
        raise ValueError("Invalid RDAP zoneSigned flag")
    if delegation is not None and not isinstance(delegation, bool):
        raise ValueError("Invalid RDAP delegationSigned flag")
    max_sig_life = secure.get("maxSigLife")
    if max_sig_life is not None and (isinstance(max_sig_life, bool) or not isinstance(max_sig_life, int)):
        raise ValueError("Invalid RDAP maxSigLife")
    return tuple(dict.fromkeys(algorithms)), RdapSecureDns(zone, delegation, max_sig_life, tuple(dict.fromkeys(keys)))


def _registration(payload: object, domain: str) -> DomainRegistrationEvidence:
    if not isinstance(payload, dict) or payload.get("objectClassName") != "domain":
        raise ValueError("Expected an RDAP domain response")
    name = _text(payload.get("ldhName")) or _text(payload.get("unicodeName"))
    if name and ascii_hostname(name) != domain:
        raise ValueError("RDAP response describes a different domain")

    missing: list[str] = []
    redacted: list[str] = []
    events: list[RdapEvent] = []
    event_items = _objects(payload, "events")
    if not event_items:
        missing.append("events")
    for event in event_items:
        action = _text(event.get("eventAction"))
        if action is None:
            missing.append("eventAction")
            continue
        events.append(RdapEvent(action, _parse_date(event.get("eventDate"))))

    dates: dict[str, RdapDate] = {}
    for event in events:
        if event.date is None:
            continue
        if event.action == "registration":
            dates.setdefault("registration", event.date)
        elif event.action == "expiration":
            dates.setdefault("expiration", event.date)
        elif event.action in ("last changed", "last modified"):
            dates.setdefault("last_changed", event.date)
    if "registration" not in dates:
        missing.append("registration_date")
    if "expiration" not in dates:
        missing.append("expiration_date")
    if "last_changed" not in dates:
        missing.append("last_changed_date")

    statuses = payload.get("status", [])
    if not isinstance(statuses, list) or any(not isinstance(status, str) for status in statuses):
        raise ValueError("Invalid RDAP status array")
    if not statuses:
        missing.append("domain_statuses")

    nameservers = []
    server_items = _objects(payload, "nameservers")
    if not server_items:
        missing.append("nameservers")
    for server in server_items:
        server_name = _text(server.get("ldhName")) or _text(server.get("unicodeName"))
        if server_name:
            nameservers.append(ascii_hostname(server_name))

    registrar_name, registrar_id, iana_id = _registrar(payload, missing, redacted)
    algorithms, secure_dns = _dnssec(payload)
    if "ldhName" not in payload and "unicodeName" not in payload:
        missing.append("ldhName")

    return DomainRegistrationEvidence(
        registration_date=dates["registration"].raw if "registration" in dates else None,
        expiration_date=dates["expiration"].raw if "expiration" in dates else None,
        registrar=registrar_name,
        domain_statuses=tuple(dict.fromkeys(statuses)),
        nameservers=tuple(dict.fromkeys(nameservers)),
        registrar_handle=registrar_id,
        registrar_iana_id=iana_id,
        registration=dates.get("registration"),
        expiration=dates.get("expiration"),
        last_changed=dates.get("last_changed"),
        events=tuple(events),
        dnssec_algorithms=algorithms,
        secure_dns=secure_dns,
        redactions=_redactions(payload),
        redacted_fields=tuple(dict.fromkeys(redacted)),
        missing_fields=tuple(dict.fromkeys(missing)),
    )


def _network_registration(payload: object, address: str) -> NetworkRegistrationEvidence:
    if not isinstance(payload, dict) or payload.get("objectClassName") != "ip network":
        raise ValueError("Expected an RDAP IP network response")
    ip = ip_address(address)
    start = _text(payload.get("startAddress"))
    end = _text(payload.get("endAddress"))
    missing: list[str] = []
    for boundary, is_start in ((start, True), (end, False)):
        if boundary is None:
            continue
        bound = ip_address(boundary)
        if bound.version != ip.version or (bound > ip if is_start else bound < ip):
            raise ValueError("RDAP network does not cover the requested address")
    for field, value in (("startAddress", start), ("endAddress", end), ("name", _text(payload.get("name"))),
                         ("handle", _text(payload.get("handle"))), ("country", _text(payload.get("country")))):
        if value is None:
            missing.append(field)
    return NetworkRegistrationEvidence(
        name=_text(payload.get("name")),
        handle=_text(payload.get("handle")),
        start_address=start,
        end_address=end,
        country_code=_text(payload.get("country")),
        redactions=_redactions(payload),
        missing_fields=tuple(missing),
    )


def _source(url: str | None, fallback: str) -> str:
    return urlsplit(url or "").hostname or fallback


def _error_body(error: HTTPError) -> str:
    stream = getattr(error, "fp", None)
    if stream is None:
        return ""
    try:
        return stream.read(4096).decode("utf-8", "replace").lower()
    except (OSError, ValueError):
        return ""


def _http_attempt(error: HTTPError, source: str, checked_at: str) -> RdapAttempt[None]:
    # lookup_error closes the HTTPError stream, so inspect the body first.
    body = _error_body(error)
    result = lookup_error(error, source, checked_at)
    code = error.code
    detail = result.detail
    if code == 404:
        if source == _BOOTSTRAP:
            unsupported = any(marker in body for marker in ("unsupported tld", "not supported", "no rdap server"))
            return RdapAttempt(
                LookupStatus.SOURCE_UNAVAILABLE,
                RdapOutcome.UNSUPPORTED_TLD if unsupported else RdapOutcome.BOOTSTRAP_UNAVAILABLE,
                source=source, checked_at=checked_at,
                detail="Unsupported TLD in RDAP bootstrap" if unsupported
                else "No authoritative RDAP service found",
                http_status=code,
            )
        return RdapAttempt(
            LookupStatus.NO_RECORDS, RdapOutcome.AUTHORITATIVE_NOT_FOUND,
            source=source, checked_at=checked_at, http_status=code,
        )
    if code == 429:
        outcome, detail = RdapOutcome.RATE_LIMITED, "HTTP 429 rate limit"
    elif code in (401, 403):
        outcome, detail = RdapOutcome.ACCESS_RESTRICTED, f"HTTP {code} access restricted"
    elif 500 <= code < 600:
        outcome, detail = RdapOutcome.OUTAGE, f"HTTP {code} provider outage"
    else:
        outcome, detail = RdapOutcome.MALFORMED_RESPONSE, f"HTTP {code} invalid response"
    return RdapAttempt(
        result.status, outcome, source=source, checked_at=checked_at, detail=detail,
        http_status=code, retry_after_seconds=result.retry_after_seconds,
    )


def _collect(
    kind: str,
    subject: str,
    parse: Callable[[object, str], T],
    timeout: float,
) -> RdapAttempt[T]:
    checked_at = checked_now()
    source = _BOOTSTRAP
    try:
        payload, final_url = fetch_json(
            f"https://{_BOOTSTRAP}/{kind}/{quote(subject, safe=':')}",
            timeout=timeout,
            accept="application/rdap+json, application/json",
        )
        source = _source(final_url, source)
        if urlsplit(final_url).scheme != "https":
            raise ValueError("RDAP redirect must remain on HTTPS")
        data = parse(payload, subject)
    except HTTPError as error:
        return _http_attempt(error, _source(error.geturl(), source), checked_at)
    except TimeoutError:
        return RdapAttempt(
            LookupStatus.LOOKUP_FAILED, RdapOutcome.TIMEOUT, source=source,
            checked_at=checked_at, detail="Timeout contacting RDAP",
        )
    except ValueError as error:
        return RdapAttempt(
            LookupStatus.LOOKUP_FAILED, RdapOutcome.MALFORMED_RESPONSE, source=source,
            checked_at=checked_at, detail=f"Invalid RDAP response: {error}",
        )
    except OSError as error:
        text = str(error).lower()
        timed_out = "timed out" in text or "timeout" in text
        return RdapAttempt(
            LookupStatus.LOOKUP_FAILED,
            RdapOutcome.TIMEOUT if timed_out else RdapOutcome.OUTAGE,
            source=source, checked_at=checked_at,
            detail="Timeout contacting RDAP" if timed_out else "Request failed",
        )
    outcome = RdapOutcome.FOUND
    detail = None
    if getattr(data, "missing_fields", ()):
        outcome, detail = RdapOutcome.MISSING_FIELD, "RDAP response missing fields"
    elif getattr(data, "redacted_fields", ()) or getattr(data, "redactions", ()):
        outcome, detail = RdapOutcome.REDACTED_FIELD, "RDAP response contains redactions"
    object.__setattr__(data, "source_registry", source)
    object.__setattr__(data, "collected_at", checked_at)
    return RdapAttempt(LookupStatus.FOUND, outcome, data=data, source=source, checked_at=checked_at, detail=detail)


def compare_registration_dates(
    rdap_date: RdapDate | None,
    other_date: str | RdapDate | None,
    *,
    other_source: str = "WhoisJSON",
) -> DateDisagreement:
    """Explain a one-day RDAP/WhoisJSON difference without resolving it.

    A one-day gap can be a timezone rendering, date-only precision, or a real
    conflict. The classification is descriptive only; both raw observations
    stay in ``observations`` and no value is selected as correct.
    """
    other = other_date if isinstance(other_date, RdapDate) else _parse_date(other_date)
    first = (rdap_date.raw if rdap_date else None)
    second = (other.raw if other else None)
    observations = tuple(
        (label, raw) for label, raw in (("RDAP", first), (other_source, second)) if raw is not None
    )
    if rdap_date is None or other is None:
        return DateDisagreement("unavailable", observations, note="One source supplied no date")
    first_at = rdap_date.normalized
    second_at = other.normalized
    if first_at is None or second_at is None:
        return DateDisagreement("contradictory", observations, note="An unparseable date cannot be compared")
    delta = abs(
        (datetime.fromisoformat(first_at) - datetime.fromisoformat(second_at)).total_seconds()
    )
    if delta == 0:
        return DateDisagreement("identical", observations, delta_seconds=0)
    if rdap_date.date_only or other.date_only:
        return DateDisagreement(
            "date_only_precision", observations, delta_seconds=delta,
            note="Date-only precision can differ by one day without a conflict",
        )
    if delta <= 86400:
        return DateDisagreement(
            "timezone_precision", observations, delta_seconds=delta,
            note="Offset rendering may shift a timestamp by one calendar day",
        )
    return DateDisagreement(
        "contradictory", observations, delta_seconds=delta,
        note="Sources disagree beyond a timezone/date-only boundary; both are preserved",
    )


def collect_domain_evidence(
    domain: str, *, timeout: float = 5.0
) -> RdapAttempt[DomainRegistrationEvidence]:
    """Uncached native RDAP evidence, including the fine-grained outcome."""
    return _collect("domain", ascii_hostname(domain), _registration, timeout)


def collect_network_evidence(
    address: IPv4Address | IPv6Address, *, timeout: float = 5.0
) -> RdapAttempt[NetworkRegistrationEvidence]:
    """Uncached IP RDAP evidence; no ASN is inferred from the network name."""
    return _collect("ip", str(address), _network_registration, timeout)


def lookup_rdap(
    domain: str, *, timeout: float = 5.0, cache: EnrichmentCache | None = None
) -> LookupResult[Registration]:
    """Look up the registrable domain and attribute data to the registry server."""
    domain = ascii_hostname(domain)
    return cached_lookup(
        cache, _BOOTSTRAP, "domain", domain,
        lambda: _collect("domain", domain, _registration, timeout).as_lookup_result(),
    )


def lookup_network_registration(
    address: IPv4Address | IPv6Address, *,
    timeout: float = 5.0,
    cache: EnrichmentCache | None = None,
) -> LookupResult[NetworkRegistration]:
    """Look up the public IP allocation at its regional Internet registry."""
    subject = str(address)
    return cached_lookup(
        cache, _BOOTSTRAP, "ip", subject,
        lambda: _collect("ip", subject, _network_registration, timeout).as_lookup_result(),
    )


__all__ = [
    "RdapOutcome", "RdapDate", "RdapEvent", "RdapRedaction", "RdapSecureDns",
    "DomainRegistrationEvidence", "NetworkRegistrationEvidence", "RdapAttempt",
    "DateDisagreement", "collect_domain_evidence", "collect_network_evidence",
    "compare_registration_dates", "lookup_rdap", "lookup_network_registration",
]
