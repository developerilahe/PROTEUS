
"""Bounded DNS collection for PROTEUS Mail Shield."""

from __future__ import annotations

import re
import dns.flags
from time import monotonic

from core.enrichment import dns as shared_dns
from core.enrichment.models import LookupStatus
from core.normalize import is_valid_domain, to_ascii

from .models import MailEvidence


MAX_DNS_QUERIES = 40
MAX_RUNTIME_SECONDS = 15.0
QUERY_TIMEOUT_SECONDS = 3.0

MAX_RECORDS = 64
MAX_RECORD_BYTES = 8192
MAX_RESPONSE_BYTES = 65536

ALLOWED_RECORD_TYPES = frozenset({
    "TXT", "MX", "A", "AAAA", "PTR"
})

_SELECTOR_LABEL = re.compile(
    r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?"
)


def validate_domain(domain: str) -> str:
    """Return a validated ASCII domain."""

    if not isinstance(domain, str) or not is_valid_domain(domain):
        raise ValueError("Invalid domain name")

    return to_ascii(domain)


def validate_spf_dns_name(name: str) -> str:
    """Validate a DNS name used by SPF mechanisms."""

    if not isinstance(name, str):
        raise ValueError("Invalid SPF DNS name")

    name = name.removesuffix(".").lower()

    if not name or not name.isascii():
        raise ValueError("Invalid SPF DNS name")

    if len(name) > 253:
        raise ValueError("SPF DNS name is too long")

    labels = name.split(".")

    if len(labels) < 2:
        raise ValueError("Invalid SPF DNS name")

    for label in labels:
        if not re.fullmatch(
            r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?",
            label,
        ):
            raise ValueError("Invalid SPF DNS label")

    if not re.search(r"[a-z]", labels[-1]):
        raise ValueError("Invalid SPF DNS suffix")

    return name

def validate_selector(selector: str) -> str:
    """Validate an explicitly supplied DKIM selector."""

    if not isinstance(selector, str):
        raise ValueError("Invalid DKIM selector")

    if not selector or len(selector) > 253:
        raise ValueError("Invalid DKIM selector")

    if not all(
        _SELECTOR_LABEL.fullmatch(label)
        for label in selector.split(".")
    ):
        raise ValueError("Invalid DKIM selector")

    return selector.lower()


def validate_query_name(name: str) -> str:
    """Validate ordinary and supported email-policy DNS names."""

    if not isinstance(name, str):
        raise ValueError("Invalid DNS query name")

    name = name.lower().rstrip(".")

    if len(name) > 253:
        raise ValueError("DNS query name is too long")

    if name.startswith("_dmarc.") and _SELECTOR_LABEL.fullmatch(name[7:]) and not name[7:].isdigit():
        return name

    for prefix in ("_dmarc.", "_mta-sts.", "_smtp._tls."):
        if name.startswith(prefix):
            return prefix + validate_domain(name[len(prefix):])

    if "._domainkey." in name:
        selector, domain = name.split("._domainkey.", 1)

        return (
            validate_selector(selector)
            + "._domainkey."
            + validate_domain(domain)
        )

    return validate_spf_dns_name(name)

class _CaptureResolver:
    """Preserve complete bounded records before shared DNS formatting."""

    def __init__(self, resolver):
        self.resolver = resolver
        self.records: tuple[str, ...] = ()
        self.incomplete = False

    def resolve(self, name, record_type, **kwargs):
        answer = self.resolver.resolve(
            name, record_type, **kwargs
        )
        response = getattr(answer, "response", None)

        if response is not None and response.flags & dns.flags.TC:
            self.incomplete = True
        records = []
        total_bytes = 0

        for index, record in enumerate(answer):
            if index >= MAX_RECORDS:
                self.incomplete = True
                break

            if record_type == "TXT":
                parts = getattr(record, "strings", None)

                if parts is None:
                    self.incomplete = True
                    break

                raw = b"".join(parts)

            else:
                raw = record.to_text().encode("utf-8")

            total_bytes += len(raw)

            if (
                len(raw) > MAX_RECORD_BYTES
                or total_bytes > MAX_RESPONSE_BYTES
            ):
                self.incomplete = True
                break

            try:
                records.append(raw.decode("ascii"))
            except UnicodeDecodeError:
                # Do not silently change malformed policy bytes.
                records.append(raw.decode("ascii", "backslashreplace"))
                self.incomplete = True

        self.records = tuple(records)

        return answer


class MailDNSClient:
    """Per-audit DNS client with caching and collection limits."""

    def __init__(
        self,
        resolver=None,
        *,
        max_queries: int = MAX_DNS_QUERIES,
        runtime_seconds: float = MAX_RUNTIME_SECONDS,
        query_timeout: float = QUERY_TIMEOUT_SECONDS,
    ):
        if not 1 <= max_queries <= MAX_DNS_QUERIES:
            raise ValueError("Invalid DNS query budget")

        if not 0 < runtime_seconds <= MAX_RUNTIME_SECONDS:
            raise ValueError("Invalid DNS runtime budget")

        if not 0 < query_timeout <= QUERY_TIMEOUT_SECONDS:
            raise ValueError("Invalid DNS query timeout")

        resolver = resolver if resolver is not None else shared_dns._resolver()
        # Windows can return a configured Resolver object with no nameservers.
        # No request was made in that case, so a DNS response code is misleading.
        self._resolver = None if getattr(resolver, "nameservers", None) == [] else resolver

        self._max_queries = max_queries
        self._query_timeout = query_timeout

        self._started_at = monotonic()
        self._deadline = self._started_at + runtime_seconds

        self._queries_used = 0
        self._cache: dict[tuple[str, str], MailEvidence] = {}

    @property
    def queries_used(self) -> int:
        return self._queries_used

    @property
    def runtime_seconds(self) -> float:
        return monotonic() - self._started_at

    def remaining_seconds(self) -> float:
        return max(0.0, self._deadline - monotonic())

    def lookup(self, name: str, record_type: str) -> MailEvidence:
        name = validate_query_name(name)

        if len(name.encode("ascii")) > 253:
            raise ValueError("DNS query name is too long")

        record_type = record_type.upper()

        if record_type not in ALLOWED_RECORD_TYPES:
            raise ValueError("Unsupported DNS record type")

        key = (name, record_type)

        if key in self._cache:
            return self._cache[key]

        remaining = self.remaining_seconds()

        if (
            self._queries_used >= self._max_queries
            or remaining < 0.05
        ):
            return MailEvidence(
                query_name=name,
                record_type=record_type,
                lookup_status=LookupStatus.NOT_COLLECTED,
                detail="DNS collection budget reached",
            )

        capture = (
            _CaptureResolver(self._resolver)
            if self._resolver is not None
            else None
        )

        if capture is not None:
            self._queries_used += 1

        outcome = shared_dns._query(
            capture,
            name + ".",
            record_type,
            min(self._query_timeout, remaining),
        )

        result = outcome.result
        status = result.status
        detail = result.detail
        records = ()

        if capture is not None:
            if capture.incomplete or outcome.observation.truncated:
                if status in (
                    LookupStatus.FOUND,
                    LookupStatus.NO_RECORDS,
                ):
                    status = LookupStatus.LOOKUP_FAILED
                    detail = "INCOMPLETE_DNS_RESPONSE"

            if status == LookupStatus.FOUND:
                records = capture.records

                if not records:
                    status = LookupStatus.LOOKUP_FAILED
                    detail = "INCOMPLETE_DNS_RESPONSE"

        source = result.source
        if source and source.startswith("DNS resolver "):
            source = "Configured DNS resolver"
        evidence = MailEvidence(
            query_name=name,
            record_type=record_type,
            lookup_status=status,
            records=records,
            source=source,
            checked_at=result.checked_at,
            detail=detail,
        )

        if status in (
            LookupStatus.FOUND,
            LookupStatus.NO_RECORDS,
        ):
            self._cache[key] = evidence

        return evidence

    def txt(self, domain: str) -> MailEvidence:
        return self.lookup(validate_domain(domain), "TXT")

    def spf(self, domain: str) -> MailEvidence:
        return self.txt(domain)

    def spf_target(self, name: str) -> MailEvidence:
        return self.lookup(
            validate_spf_dns_name(name),
            "TXT",
        )

    def dkim(self, domain: str, selector: str) -> MailEvidence:
        domain = validate_domain(domain)
        selector = validate_selector(selector)

        return self.lookup(
            f"{selector}._domainkey.{domain}",
            "TXT",
        )

    def dmarc(self, domain: str) -> MailEvidence:
        return self.lookup(
            f"_dmarc.{domain}",
            "TXT",
        )

    def mta_sts(self, domain: str) -> MailEvidence:
        return self.lookup(
            f"_mta-sts.{validate_domain(domain)}",
            "TXT",
        )

    def tls_rpt(self, domain: str) -> MailEvidence:
        return self.lookup(
            f"_smtp._tls.{validate_domain(domain)}",
            "TXT",
        )

    def mx(self, domain: str) -> MailEvidence:
        return self.lookup(validate_domain(domain), "MX")
