"""Bounded native DNS collection with protocol-level provenance.

A DNS answer is an observation, never a connection permit. Address
classification stays in ``core.identity``; this module never connects to an
address obtained from an answer, and its answer-address projection always
reports connection permission as withheld.
"""

from __future__ import annotations

import re
from concurrent.futures import ThreadPoolExecutor, wait
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from ipaddress import IPv4Address, IPv6Address
from threading import Lock
from time import monotonic

import dns.flags
import dns.rcode
import dns.rdataclass
import dns.rdatatype
from dns.exception import DNSException, FormError, Timeout
from dns.resolver import (
    LifetimeTimeout,
    NoAnswer,
    NoNameservers,
    NoResolverConfiguration,
    NXDOMAIN,
    Resolver,
)

from core.identity import parse_ip_identity

from .cache import EnrichmentCache, cached_lookup
from .models import DnsEnrichment, LookupResult, LookupStatus
from .names import ascii_hostname, dns_target_ok, policy_query_name


_SOURCE = "System DNS"
_UNAVAILABLE = LookupResult[None](
    LookupStatus.SOURCE_UNAVAILABLE, source=_SOURCE, detail="No DNS resolver configured"
)
_NOT_COLLECTED = LookupResult[tuple[str, ...]](LookupStatus.NOT_COLLECTED)
_RECORD_TYPES = ("A", "AAAA", "MX", "NS", "TXT")
_EXTRA_TYPES = ("CNAME", "SOA", "CAA")

_SPF = re.compile(r"^v=spf1(?: |$)", re.IGNORECASE)
_DMARC = re.compile(r"^v=DMARC1(?:\s*;|$)")
_MTA_STS = re.compile(r"^v=STSv1(?:\s*;|$)")
_TLSRPT = re.compile(r"^v=TLSRPTv1(?:\s*;|$)")
_BIMI = re.compile(r"^v=BIMI1(?:\s*;|$)", re.IGNORECASE)

_POLICY = (
    ("dmarc", "_dmarc", _DMARC),
    ("mta_sts", "_mta-sts", _MTA_STS),
    ("tlsrpt", "_smtp-tlsrpt", _TLSRPT),
)
_KNOWN_RCODES = frozenset({
    "NOERROR", "NXDOMAIN", "NODATA", "SERVFAIL", "REFUSED", "TIMEOUT",
    "TRUNCATED", "MALFORMED",
})


@dataclass(frozen=True)
class _Limits:
    """Hard collection ceilings; no query may exceed them."""

    max_records_per_query: int = 64
    max_rdata_chars: int = 256
    max_response_chars: int = 16384
    max_cname_chain: int = 8
    max_queries_per_candidate: int = 24
    max_concurrency: int = 4
    total_runtime_seconds: float = 8.0
    min_query_timeout: float = 0.05
    max_query_timeout: float = 5.0


LIMITS = _Limits()


@dataclass(frozen=True)
class DnsRecord:
    """One bounded resource record with its protocol fields preserved."""

    owner: str
    record_type: str
    rdata: str
    ttl: int | None = None
    preference: int | None = None
    target: str | None = None
    primary: str | None = None
    serial: int | None = None
    refresh: int | None = None
    retry: int | None = None
    expire: int | None = None
    minimum: int | None = None
    parts: tuple[str, ...] = ()


@dataclass(frozen=True)
class DnsQueryObservation:
    """The protocol-level outcome of one ``(name, type)`` query."""

    name: str
    record_type: str
    status: LookupStatus
    rcode: str | None
    resolver: str | None
    checked_at: str | None
    detail: str | None = None
    records: tuple[DnsRecord, ...] = ()
    chain: tuple[DnsRecord, ...] = ()
    authority: tuple[DnsRecord, ...] = ()
    truncated: bool = False


@dataclass(frozen=True)
class DnsContradiction:
    """Observations that cannot all describe one DNS state.

    Both sides are kept with their own resolver identity and collection time;
    nothing is silently reconciled into a single value.
    """

    reason: str
    name: str
    record_type: str
    observations: tuple[DnsQueryObservation, ...]


@dataclass(frozen=True)
class AnswerAddress:
    """An address from an answer, with connection permission always withheld."""

    address: str
    classification: str
    collection_target_allowed: bool
    connection_permission: str = "NOT_AUTHORIZED"


@dataclass(frozen=True)
class NativeDnsEnrichment(DnsEnrichment):
    """Compatibility-preserving DNS collection with the missing record types."""

    cname: LookupResult[tuple[str, ...]] = _NOT_COLLECTED
    soa: LookupResult[tuple[str, ...]] = _NOT_COLLECTED
    caa: LookupResult[tuple[str, ...]] = _NOT_COLLECTED
    ptr: LookupResult[tuple[str, ...]] = _NOT_COLLECTED
    mta_sts: LookupResult[tuple[str, ...]] = _NOT_COLLECTED
    tlsrpt: LookupResult[tuple[str, ...]] = _NOT_COLLECTED
    bimi: LookupResult[tuple[str, ...]] = _NOT_COLLECTED
    cname_chain: tuple[str, ...] = ()
    answer_addresses: tuple[AnswerAddress, ...] = ()
    observations: tuple[DnsQueryObservation, ...] = ()
    contradictions: tuple[DnsContradiction, ...] = ()
    queries_used: int = 0
    runtime_seconds: float = 0.0


@dataclass(frozen=True)
class _QueryOutcome:
    result: LookupResult[tuple[str, ...]]
    observation: DnsQueryObservation


class _Budget:
    """Query-count and wall-clock budget shared by one candidate collection."""

    def __init__(self, timeout: float) -> None:
        self.timeout = timeout
        self.deadline = monotonic() + LIMITS.total_runtime_seconds
        self.queries = 0
        self._lock = Lock()

    def remaining(self) -> float:
        return max(0.0, self.deadline - monotonic())

    def reserve(self, lifetime: float) -> float | None:
        with self._lock:
            if self.queries >= LIMITS.max_queries_per_candidate:
                return None
            remaining = self.deadline - monotonic()
            if remaining <= 0:
                return None
            self.queries += 1
            return min(lifetime, remaining)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _clamp_timeout(timeout: float) -> float:
    try:
        value = float(timeout)
    except (TypeError, ValueError):
        value = 3.0
    return min(max(value, LIMITS.min_query_timeout), LIMITS.max_query_timeout)


def _as_int(value: object) -> int | None:
    try:
        return int(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return None


def _name_text(value: object) -> str | None:
    if value is None:
        return None
    to_text = getattr(value, "to_text", None)
    if callable(to_text):
        try:
            return to_text()
        except (TypeError, ValueError):
            return str(value)
    return str(value)


def _record_text(record: object, record_type: str) -> str:
    if record_type == "TXT":
        strings = getattr(record, "strings", None)
        if strings is not None:
            joined = b"".join(
                part if isinstance(part, bytes) else str(part).encode("utf-8")
                for part in strings
            )
            return joined.decode("utf-8", "backslashreplace")[: LIMITS.max_rdata_chars]
    to_text = getattr(record, "to_text", None)
    text = to_text() if callable(to_text) else str(record)
    return text[: LIMITS.max_rdata_chars]


def _record(
    owner: str, record_type: str, rdata: object, ttl: object
) -> DnsRecord:
    parts: tuple[str, ...] = ()
    strings = getattr(rdata, "strings", None)
    if strings is not None:
        parts = tuple(
            part.decode("utf-8", "backslashreplace") if isinstance(part, bytes) else str(part)
            for part in strings[: LIMITS.max_records_per_query]
        )
    return DnsRecord(
        owner=owner,
        record_type=record_type,
        rdata=_record_text(rdata, record_type),
        ttl=_as_int(ttl),
        preference=_as_int(getattr(rdata, "preference", None)),
        target=_name_text(getattr(rdata, "target", None) or getattr(rdata, "exchange", None)),
        primary=_name_text(getattr(rdata, "mname", None)),
        serial=_as_int(getattr(rdata, "serial", None)),
        refresh=_as_int(getattr(rdata, "refresh", None)),
        retry=_as_int(getattr(rdata, "retry", None)),
        expire=_as_int(getattr(rdata, "expire", None)),
        minimum=_as_int(getattr(rdata, "minimum", None)),
        parts=parts,
    )


def _bounded(records: list[DnsRecord]) -> tuple[tuple[DnsRecord, ...], bool]:
    kept: list[DnsRecord] = []
    used = 0
    truncated = False
    for item in records[: LIMITS.max_records_per_query]:
        size = len(item.rdata)
        if used + size > LIMITS.max_response_chars:
            truncated = True
            break
        used += size
        kept.append(item)
    return tuple(kept), truncated


def _answer_records(answer: object, owner: str, record_type: str) -> tuple[DnsRecord, ...]:
    try:
        rdatas = list(answer)[: LIMITS.max_records_per_query]
    except (TypeError, DNSException):
        return ()
    rrset = getattr(answer, "rrset", None)
    ttl = getattr(rrset, "ttl", None)
    return tuple(_record(owner, record_type, item, ttl) for item in rdatas)


def _section_records(section: object, owner: str, record_type: str) -> tuple[DnsRecord, ...]:
    """Read one RRset from a DNS message section without guessing at mocks."""
    if section is None:
        return ()
    getter = getattr(section, "get_rdataset", None)
    if not callable(getter):
        return ()
    wanted = getattr(dns.rdatatype, record_type, None)
    if wanted is None:
        return ()
    try:
        rrset = getter(dns.rdataclass.IN, wanted)
    except (KeyError, TypeError, ValueError):
        return ()
    if rrset is None:
        return ()
    ttl = getattr(rrset, "ttl", None)
    try:
        rdatas = list(rrset)[: LIMITS.max_records_per_query]
    except (TypeError, DNSException):
        return ()
    return tuple(_record(owner, record_type, item, ttl) for item in rdatas)


def _response_sections(answer: object) -> tuple[object | None, object | None]:
    response = getattr(answer, "response", None)
    if response is None:
        return None, None
    return (
        getattr(response, "answer", None),
        getattr(response, "authority", None),
    )


def _rcode_from_error(error: object) -> str | None:
    response = getattr(error, "response", None)
    rcode = getattr(response, "rcode", None)
    if not callable(rcode):
        return None
    try:
        return dns.rcode.to_text(rcode()).upper()
    except (TypeError, ValueError):
        return None


def _rcode_from_answer(answer: object) -> str | None:
    response = getattr(answer, "response", None)
    rcode = getattr(response, "rcode", None)
    if not callable(rcode):
        return None
    try:
        return dns.rcode.to_text(rcode()).upper()
    except (TypeError, ValueError):
        return None


def _rcode_from_detail(detail: str | None) -> str | None:
    if not detail:
        return None
    token = detail.upper()
    return token if token in _KNOWN_RCODES else None


def _source_of(answer: object) -> str:
    nameserver = getattr(answer, "nameserver", None)
    return f"DNS resolver {nameserver}" if nameserver else _SOURCE


def _query(
    resolver: Resolver | None,
    name: str,
    record_type: str,
    timeout: float,
    budget: _Budget | None = None,
) -> _QueryOutcome:
    """Resolve one name/type with an explicit RCODE and metadata observation."""
    checked_at = _now()
    base = DnsQueryObservation(
        name=name, record_type=record_type, status=LookupStatus.NOT_COLLECTED,
        rcode=None, resolver=_SOURCE, checked_at=None,
    )
    if resolver is None:
        return _QueryOutcome(
            _UNAVAILABLE,
            replace(base, status=_UNAVAILABLE.status, detail=_UNAVAILABLE.detail),
        )

    lifetime = _clamp_timeout(timeout)
    if budget is not None:
        granted = budget.reserve(lifetime)
        if granted is None:
            skipped = LookupResult(
                LookupStatus.NOT_COLLECTED, detail="DNS collection budget reached"
            )
            return _QueryOutcome(
                skipped, replace(base, status=skipped.status, detail=skipped.detail)
            )
        lifetime = granted

    try:
        answer = resolver.resolve(
            name, record_type, lifetime=lifetime, raise_on_no_answer=False, search=False
        )
    except NXDOMAIN as error:
        rcode, detail, status = "NXDOMAIN", "NXDOMAIN", LookupStatus.NO_RECORDS
        return _QueryOutcome(
            LookupResult(status, source=_SOURCE, checked_at=checked_at, detail=detail),
            replace(base, status=status, rcode=rcode, resolver=_SOURCE,
                    checked_at=checked_at, detail=detail),
        )
    except NoAnswer:
        rcode, detail, status = "NOERROR", "NODATA", LookupStatus.NO_RECORDS
        return _QueryOutcome(
            LookupResult(status, source=_SOURCE, checked_at=checked_at, detail=detail),
            replace(base, status=status, rcode=rcode, resolver=_SOURCE,
                    checked_at=checked_at, detail=detail),
        )
    except (Timeout, LifetimeTimeout):
        rcode, detail, status = "TIMEOUT", "TIMEOUT", LookupStatus.LOOKUP_FAILED
        return _QueryOutcome(
            LookupResult(status, source=_SOURCE, checked_at=checked_at, detail=detail),
            replace(base, status=status, rcode=rcode, resolver=_SOURCE,
                    checked_at=checked_at, detail=detail),
        )
    except FormError:
        rcode, detail, status = "MALFORMED", "MALFORMED", LookupStatus.LOOKUP_FAILED
        return _QueryOutcome(
            LookupResult(status, source=_SOURCE, checked_at=checked_at, detail=detail),
            replace(base, status=status, rcode=rcode, resolver=_SOURCE,
                    checked_at=checked_at, detail=detail),
        )
    except NoNameservers as error:
        rcode = _rcode_from_error(error) or "SERVFAIL"
        status = LookupStatus.LOOKUP_FAILED
        return _QueryOutcome(
            LookupResult(status, source=_SOURCE, checked_at=checked_at, detail=rcode),
            replace(base, status=status, rcode=rcode, resolver=_SOURCE,
                    checked_at=checked_at, detail=rcode),
        )
    except (DNSException, OSError) as error:
        rcode = _rcode_from_error(error)
        detail = rcode or type(error).__name__
        status = LookupStatus.LOOKUP_FAILED
        return _QueryOutcome(
            LookupResult(status, source=_SOURCE, checked_at=checked_at, detail=detail),
            replace(base, status=status, rcode=rcode, resolver=_SOURCE,
                    checked_at=checked_at, detail=detail),
        )

    source = _source_of(answer)
    rcode = _rcode_from_answer(answer) or "NOERROR"
    answer_section, authority_section = _response_sections(answer)
    raw_records = list(_answer_records(answer, name, record_type))
    records, truncated = _bounded(raw_records)
    chain, chain_truncated = _bounded(
        list(_section_records(answer_section, name, "CNAME"))
    )
    authority, authority_truncated = _bounded(
        list(_section_records(authority_section, name, "SOA"))
    )
    truncated = truncated or chain_truncated or authority_truncated
    flags = getattr(getattr(answer, "response", None), "flags", 0)
    if isinstance(flags, int) and flags & dns.flags.TC:
        truncated = True
    detail = "TRUNCATED" if truncated else None

    observation = replace(
        base, status=LookupStatus.FOUND, rcode=rcode, resolver=source,
        checked_at=checked_at, detail=detail, records=records, chain=chain,
        authority=authority, truncated=truncated,
    )
    if rcode == "NXDOMAIN":
        result = LookupResult(
            LookupStatus.NO_RECORDS, source=source, checked_at=checked_at,
            detail="NXDOMAIN",
        )
        return _QueryOutcome(
            result, replace(observation, status=LookupStatus.NO_RECORDS,
                            rcode="NXDOMAIN", detail="NXDOMAIN"),
        )
    if rcode not in ("NOERROR", "NODATA"):
        result = LookupResult(
            LookupStatus.LOOKUP_FAILED, source=source, checked_at=checked_at,
            detail=rcode,
        )
        return _QueryOutcome(
            result, replace(observation, status=LookupStatus.LOOKUP_FAILED, detail=rcode)
        )
    if not records:
        result = LookupResult(
            LookupStatus.NO_RECORDS, source=source, checked_at=checked_at, detail="NODATA"
        )
        return _QueryOutcome(
            result, replace(observation, status=LookupStatus.NO_RECORDS, rcode="NOERROR",
                            detail="NODATA"),
        )
    values = tuple(dict.fromkeys(item.rdata for item in records))
    result = LookupResult(
        LookupStatus.FOUND, data=values, source=source, checked_at=checked_at,
        detail=detail,
    )
    return _QueryOutcome(result, observation)


def _observation_from_result(
    name: str, record_type: str, result: LookupResult[tuple[str, ...]]
) -> DnsQueryObservation:
    """Reconstruct protocol metadata for a cache hit without relabelling time."""
    return DnsQueryObservation(
        name=name, record_type=record_type, status=result.status,
        rcode=_rcode_from_detail(result.detail), resolver=result.source,
        checked_at=result.checked_at, detail=result.detail,
    )


def _lookup(
    resolver: Resolver | None,
    name: str,
    record_type: str,
    timeout: float,
    cache: EnrichmentCache | None,
    *,
    budget: _Budget | None = None,
    sink: dict[tuple[str, str], DnsQueryObservation] | None = None,
    sink_lock: Lock | None = None,
) -> LookupResult[tuple[str, ...]]:
    captured: list[DnsQueryObservation] = []

    def fetch() -> LookupResult[tuple[str, ...]]:
        outcome = _query(resolver, name, record_type, timeout, budget)
        captured.append(outcome.observation)
        return outcome.result

    result = cached_lookup(cache, _SOURCE, record_type, name, fetch)
    if sink is not None:
        observation = captured[0] if captured else _observation_from_result(
            name, record_type, result
        )
        if sink_lock is None:
            sink[(name, record_type)] = observation
        else:
            with sink_lock:
                sink[(name, record_type)] = observation
    return result


def _resolver() -> Resolver | None:
    try:
        return Resolver()
    except (NoResolverConfiguration, OSError):
        return None


def _policy(
    records: LookupResult[tuple[str, ...]], pattern: re.Pattern[str]
) -> LookupResult[tuple[str, ...]]:
    if records.status != LookupStatus.FOUND:
        return records
    values = tuple(value for value in records.data or () if pattern.match(value))
    if not values:
        return replace(records, status=LookupStatus.NO_RECORDS, data=None)
    return replace(records, data=values)


def _find_contradictions(
    observations: tuple[DnsQueryObservation, ...]
) -> tuple[DnsContradiction, ...]:
    grouped: dict[tuple[str, str], list[DnsQueryObservation]] = {}
    for observation in observations:
        grouped.setdefault(
            (observation.name.lower(), observation.record_type.upper()), []
        ).append(observation)

    found: list[DnsContradiction] = []
    for (name, record_type), group in grouped.items():
        targets = tuple(
            record.target for item in group for record in item.records if record.target
        )
        if record_type == "CNAME" and len(set(targets)) > 1:
            found.append(DnsContradiction(
                "Conflicting CNAME targets", name, record_type, tuple(group)
            ))
        if record_type in ("TXT", "DMARC"):
            for label, pattern in (("SPF", _SPF), ("DMARC", _DMARC)):
                values = {
                    record.rdata for item in group for record in item.records
                    if pattern.match(record.rdata)
                }
                if len(values) > 1:
                    found.append(DnsContradiction(
                        f"Conflicting {label} records", name, record_type, tuple(group)
                    ))
        if record_type == "SOA":
            serials = {
                record.serial for item in group for record in item.records
                if record.serial is not None
            }
            if len(serials) > 1:
                found.append(DnsContradiction(
                    "Conflicting SOA serials", name, record_type, tuple(group)
                ))

    names = {name for name, _ in grouped}
    for name in names:
        cnames = tuple(
            item for item in grouped.get((name, "CNAME"), ()) if item.records
        )
        if not cnames:
            continue
        for record_type in ("A", "AAAA", "MX", "NS", "TXT", "SOA", "CAA"):
            others = tuple(
                item for item in grouped.get((name, record_type), ()) if item.records
            )
            if others:
                found.append(DnsContradiction(
                    "CNAME coexists with other data at the same owner",
                    name, record_type, others + cnames,
                ))

    for name in names:
        at_name = tuple(
            item for item in observations if item.name.lower() == name and item.rcode
        )
        codes = {item.rcode for item in at_name}
        if "NXDOMAIN" in codes and len(codes) > 1:
            found.append(DnsContradiction(
                "NXDOMAIN contradicts other answers at the same name",
                name, "*", at_name,
            ))
    return tuple(found)


def _answer_addresses(
    addresses: tuple[LookupResult[tuple[str, ...]], ...]
) -> tuple[AnswerAddress, ...]:
    out: list[AnswerAddress] = []
    values = tuple(
        value for result in addresses for value in (result.data or ())
    )[: LIMITS.max_records_per_query]
    for value in values:
        identity = parse_ip_identity(value)
        if identity.validation.value != "valid":
            continue
        out.append(AnswerAddress(
            address=identity.canonical_address,
            classification=identity.classification.value,
            collection_target_allowed=identity.collection_target_allowed,
        ))
    return tuple(out)


def _cname_chain(
    resolver: Resolver | None,
    host: str,
    timeout: float,
    cache: EnrichmentCache | None,
    budget: _Budget,
    sink: dict[tuple[str, str], DnsQueryObservation],
    sink_lock: Lock,
    first: DnsQueryObservation,
) -> tuple[tuple[str, ...], tuple[DnsContradiction, ...]]:
    """Follow CNAME answers only, bounded and with loop detection."""
    chain: list[str] = []
    visited: set[str] = {f"{host}."}
    contradictions: list[DnsContradiction] = []
    pending = tuple(
        record.target for record in first.records if record.target
    )
    current = first
    while pending and len(chain) < LIMITS.max_cname_chain:
        next_name = pending[0]
        pending = pending[1:]
        if not dns_target_ok(next_name):
            contradictions.append(DnsContradiction(
                "Invalid CNAME target", next_name, "CNAME", (current,)
            ))
            continue
        if next_name.lower() in visited:
            continue
        visited.add(next_name.lower())
        chain.append(next_name)
        observation = sink.get((next_name, "CNAME"))
        if observation is None:
            _lookup(
                resolver, next_name, "CNAME", timeout, cache,
                budget=budget, sink=sink, sink_lock=sink_lock,
            )
            observation = sink.get((next_name, "CNAME"))
        if observation is None or not observation.records:
            continue
        targets = tuple(
            record.target for record in observation.records if record.target
        )
        for target in targets:
            if target.lower() in visited:
                contradictions.append(DnsContradiction(
                    "CNAME loop", next_name, "CNAME", (current, observation)
                ))
            else:
                pending += (target,)
        current = observation
    return tuple(chain), tuple(contradictions)


def _failed_result(error: Exception) -> LookupResult[tuple[str, ...]]:
    return LookupResult(
        LookupStatus.LOOKUP_FAILED, source=_SOURCE, checked_at=_now(),
        detail=type(error).__name__,
    )


def lookup_dns(
    domain: str, *, timeout: float = 3.0, cache: EnrichmentCache | None = None
) -> NativeDnsEnrichment:
    """Look up the exact hostname from the original bounded query set.

    CNAME and SOA metadata present in those answers is preserved, but no extra
    query is issued here. Use :func:`collect_native_dns` for the full bounded
    collection including CAA and the well-known policy names.
    """
    host = ascii_hostname(domain)
    resolver = _resolver()
    sink: dict[tuple[str, str], DnsQueryObservation] = {}
    results = {
        record_type.lower(): _lookup(
            resolver, f"{host}.", record_type, timeout, cache, sink=sink
        )
        for record_type in _RECORD_TYPES
    }
    dmarc_name = policy_query_name("_dmarc", host)
    dmarc = _lookup(resolver, dmarc_name, "TXT", timeout, cache, sink=sink)

    chain_records = tuple(
        record for observation in sink.values() for record in observation.chain
    )
    authority_records = tuple(
        record for observation in sink.values() for record in observation.authority
    )
    observations = tuple(
        sink[(name, record_type)]
        for name, record_type in (
            [(f"{host}.", item) for item in _RECORD_TYPES]
            + [(dmarc_name, "TXT")]
        )
        if (name, record_type) in sink
    )
    cname_values = tuple(dict.fromkeys(
        record.target for record in chain_records if record.target
    ))
    soa_values = tuple(dict.fromkeys(
        record.rdata for record in authority_records
    ))
    cname_obs = next((item for item in observations if item.chain), None)
    soa_obs = next((item for item in observations if item.authority), None)
    return NativeDnsEnrichment(
        **results,
        spf=_policy(results["txt"], _SPF),
        dmarc=_policy(dmarc, _DMARC),
        bimi=_policy(results["txt"], _BIMI),
        cname=(LookupResult(
            LookupStatus.FOUND, data=cname_values,
            source=cname_obs.resolver if cname_obs else _SOURCE,
            checked_at=cname_obs.checked_at if cname_obs else _now(),
        ) if cname_values else _NOT_COLLECTED),
        soa=(LookupResult(
            LookupStatus.FOUND, data=soa_values,
            source=soa_obs.resolver if soa_obs else _SOURCE,
            checked_at=soa_obs.checked_at if soa_obs else _now(),
        ) if soa_values else _NOT_COLLECTED),
        observations=observations,
        contradictions=_find_contradictions(observations),
        answer_addresses=_answer_addresses((results["a"], results["aaaa"])),
    )


def collect_native_dns(
    domain: str, *, timeout: float = 3.0, cache: EnrichmentCache | None = None
) -> NativeDnsEnrichment:
    """Full bounded DNS collection for one candidate hostname."""
    started = monotonic()
    host = ascii_hostname(domain)
    resolver = _resolver()
    budget = _Budget(timeout)
    name = f"{host}."
    sink: dict[tuple[str, str], DnsQueryObservation] = {}
    sink_lock = Lock()

    policy_names = {
        field: (policy_query_name(prefix, host), "TXT")
        for field, prefix, _ in _POLICY
    }
    queries = [(name, item) for item in _RECORD_TYPES + _EXTRA_TYPES]
    queries.extend(policy_names[field] for field, _, _ in _POLICY)

    results: dict[tuple[str, str], LookupResult[tuple[str, ...]]] = {}
    workers = min(LIMITS.max_concurrency, len(queries))
    pool = ThreadPoolExecutor(max_workers=workers)
    try:
        futures = {
            key: pool.submit(
                _lookup, resolver, key[0], key[1], timeout, cache,
                budget=budget, sink=sink, sink_lock=sink_lock,
            )
            for key in queries
        }
        done, pending = wait(futures.values(), timeout=budget.remaining())
        for future in pending:
            future.cancel()
        for key, future in futures.items():
            if future in done:
                try:
                    results[key] = future.result()
                except Exception as error:  # noqa: BLE001 - one query must not kill the scan
                    results[key] = _failed_result(error)
            else:
                results[key] = LookupResult(
                    LookupStatus.NOT_COLLECTED, detail="DNS collection budget reached"
                )
    finally:
        pool.shutdown(wait=False, cancel_futures=True)

    observations = tuple(
        sink.get(key) or _observation_from_result(key[0], key[1], result)
        for key, result in results.items()
    )
    first_cname = next(
        (
            item for item in observations
            if item.name == name and item.record_type == "CNAME"
        ),
        None,
    )
    chain: tuple[str, ...] = ()
    extra: tuple[DnsContradiction, ...] = ()
    if first_cname is not None and (first_cname.chain or first_cname.records):
        chain, extra = _cname_chain(
            resolver, host, timeout, cache, budget, sink, sink_lock, first_cname
        )
        for item in sink.values():
            if item.name not in {key[0] for key in results} and item not in observations:
                observations += (item,)

    txt = results[(name, "TXT")]
    fields: dict[str, LookupResult[tuple[str, ...]]] = {
        record_type.lower(): results[(name, record_type)]
        for record_type in _RECORD_TYPES + _EXTRA_TYPES
    }
    policy_results: dict[str, LookupResult[tuple[str, ...]]] = {}
    for field, _, pattern in _POLICY:
        policy_results[field] = _policy(results[policy_names[field]], pattern)
        if policy_results[field].status is not LookupStatus.FOUND:
            policy_results[field] = _policy(txt, pattern)

    return NativeDnsEnrichment(
        **fields,
        spf=_policy(txt, _SPF),
        **policy_results,
        bimi=_policy(txt, _BIMI),
        ptr=LookupResult(
            LookupStatus.NOT_COLLECTED,
            detail="PTR is collected per address by lookup_ptr via IP infrastructure",
        ),
        cname_chain=chain,
        answer_addresses=_answer_addresses(
            (results[(name, "A")], results[(name, "AAAA")])
        ),
        observations=observations,
        contradictions=_find_contradictions(observations) + extra,
        queries_used=budget.queries,
        runtime_seconds=round(monotonic() - started, 6),
    )


def lookup_ptr(
    address: IPv4Address | IPv6Address, *,
    timeout: float = 3.0,
    cache: EnrichmentCache | None = None,
) -> LookupResult[tuple[str, ...]]:
    """Collect PTR via the same infrastructure path, never for a banned address."""
    identity = parse_ip_identity(str(address))
    if identity.validation.value != "valid" or not identity.collection_target_allowed:
        return LookupResult(
            LookupStatus.NOT_COLLECTED,
            detail="Address is not a permitted public collection target",
        )
    return _lookup(
        _resolver(), f"{address.reverse_pointer}.", "PTR", timeout, cache
    )
