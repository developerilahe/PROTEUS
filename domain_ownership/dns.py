"""Bounded TXT-only DNS resolution for domain ownership verification."""
from __future__ import annotations

import json
import os
from dataclasses import dataclass
from typing import Protocol

from dns.exception import DNSException, Timeout
from dns.resolver import NXDOMAIN, NoResolverConfiguration, Resolver

MAX_TXT_RECORDS = 10
MAX_RESPONSE_BYTES = 4096
DEFAULT_TIMEOUT = 3.0


@dataclass(frozen=True)
class TxtLookup:
    status: str                  # FOUND | NOT_FOUND | TEMPORARY_FAILURE | TIMEOUT
    values: tuple[str, ...] = ()
    error_class: str | None = None


class TxtResolver(Protocol):
    def resolve_txt(self, name: str, *, timeout: float) -> TxtLookup:
        ...


class SystemTxtResolver:
    """Uses the system-configured resolver only; no client-supplied endpoints.

    A controlled JSON fixture may be used only outside production and is
    rejected by production startup validation. It maps exact TXT names to lists
    of strings; it is intended for browser E2E tests, not customer records.
    """

    def resolve_txt(self, name: str, *, timeout: float = DEFAULT_TIMEOUT) -> TxtLookup:
        fixture = os.environ.get(
            "PROTEUS_DOMAIN_VERIFICATION_DNS_FIXTURE", ""
        ).strip()
        if fixture and os.environ.get("PROTEUS_ENV", "development").strip().lower() != "production":
            try:
                with open(fixture, "r", encoding="utf-8") as handle:
                    values = json.load(handle).get(name)
            except (OSError, ValueError, TypeError):
                return TxtLookup("TEMPORARY_FAILURE", error_class="FIXTURE_UNAVAILABLE")
            if not isinstance(values, list) or not values:
                return TxtLookup("NOT_FOUND")
            return TxtLookup("FOUND", values=tuple(str(value) for value in values[:MAX_TXT_RECORDS]))
        try:
            resolver = Resolver()
        except (NoResolverConfiguration, OSError) as exc:
            return TxtLookup("TEMPORARY_FAILURE", error_class=type(exc).__name__)
        try:
            answer = resolver.resolve(
                name, "TXT", lifetime=timeout, raise_on_no_answer=False, search=False
            )
        except NXDOMAIN:
            return TxtLookup("NOT_FOUND")
        except Timeout:
            return TxtLookup("TIMEOUT", error_class="TIMEOUT")
        except (DNSException, OSError) as exc:
            return TxtLookup("TEMPORARY_FAILURE", error_class=type(exc).__name__)

        values: list[str] = []
        total = 0
        for record in list(answer)[:MAX_TXT_RECORDS]:
            value = b"".join(record.strings).decode("utf-8", "backslashreplace")
            total += len(value.encode("utf-8"))
            if total > MAX_RESPONSE_BYTES:
                return TxtLookup(
                    "TEMPORARY_FAILURE", values=tuple(values),
                    error_class="RESPONSE_TOO_LARGE",
                )
            values.append(value)
        if not values:
            return TxtLookup("NOT_FOUND")
        return TxtLookup("FOUND", values=tuple(values))


def get_txt_resolver() -> TxtResolver:
    return SystemTxtResolver()
