"""Deterministic fake TXT resolver for offline verification tests.

No real DNS query is made. Only TXT records at server-controlled names are
returned; CNAME delegation is reported but never followed.
"""
from __future__ import annotations

from dataclasses import dataclass

from . import models

MAX_TXT_RECORDS = 10
MAX_RESPONSE_BYTES = 4096


@dataclass(frozen=True)
class DnsResult:
    status: str                    # OK | NXDOMAIN | SERVFAIL | TIMEOUT | CNAME
    values: tuple[str, ...] = ()
    error_class: str | None = None

    @property
    def inconclusive(self) -> bool:
        return self.status in {"SERVFAIL", "TIMEOUT"}


class FakeDnsResolver:
    def __init__(self, records: tuple[models.DnsTxtRecord, ...] = (), *,
                 failures: dict[str, str] | None = None,
                 propagation_pending: frozenset[str] = frozenset()) -> None:
        self._records = records
        self._failures = failures or {}
        self._pending = propagation_pending
        self.queries: list[str] = []

    def txt(self, name: str, *, max_records: int = MAX_TXT_RECORDS,
            max_bytes: int = MAX_RESPONSE_BYTES) -> DnsResult:
        self.queries.append(name)
        failure = self._failures.get(name)
        if failure:
            return DnsResult(failure, error_class=failure)
        matching = [item for item in self._records if item.name == name]
        cname = [item for item in matching if item.kind == "CNAME"]
        if cname:
            return DnsResult("CNAME", error_class="DELEGATED")
        if not matching:
            if name in self._pending:
                return DnsResult("OK", values=())   # propagation delay, no negative evidence
            return DnsResult("NXDOMAIN")
        values: list[str] = []
        total = 0
        for record in matching[:max_records]:
            if record.kind != "TXT":
                continue
            value = "".join(record.strings)
            total += len(value.encode("utf-8"))
            if total > max_bytes:
                return DnsResult("OK", values=tuple(values), error_class="RESPONSE_TOO_LARGE")
            values.append(value)
        return DnsResult("OK", values=tuple(values))
