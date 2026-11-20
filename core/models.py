"""Immutable data contracts for the detection engine."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Mapping, Protocol


TIER_ORDER: Mapping[str, int] = {
    "CRITICAL": 0,
    "HIGH": 1,
    "WATCH": 2,
    "LOW": 3,
}


@dataclass(frozen=True)
class Candidate:
    domain: str
    ascii_form: str
    registrable: str
    family: str
    rule: str
    provenance: tuple[tuple[str, str], ...] = ()

    @property
    def provenance_dict(self) -> dict[str, str]:
        return dict(self.provenance)


@dataclass(frozen=True)
class Signal:
    key: str
    label: str
    points: int
    evidence: str = ""


@dataclass(frozen=True)
class DnsFacts:
    a_records: tuple[str, ...] = ()
    aaaa_records: tuple[str, ...] = ()
    mx_records: tuple[str, ...] = ()
    ns_records: tuple[str, ...] = ()
    spf: str | None = None
    dmarc: str | None = None
    created_days_ago: int | None = None
    registrar: str | None = None

    @property
    def is_live(self) -> bool:
        return bool(self.a_records or self.aaaa_records or self.mx_records)

    @property
    def is_mail_enabled(self) -> bool:
        return bool(self.mx_records)

    @classmethod
    def from_dict(cls, data: dict) -> "DnsFacts":
        return cls(
            a_records=tuple(data.get("a_records") or ()),
            aaaa_records=tuple(data.get("aaaa_records") or ()),
            mx_records=tuple(data.get("mx_records") or ()),
            ns_records=tuple(data.get("ns_records") or ()),
            spf=data.get("spf"),
            dmarc=data.get("dmarc"),
            created_days_ago=data.get("created_days_ago"),
            registrar=data.get("registrar"),
        )


@dataclass(frozen=True)
class Finding:
    brand: str
    candidate: Candidate
    facts: DnsFacts | None
    signals: tuple[Signal, ...]
    tier: str = "LOW"
    score: int = field(init=False, default=0)

    def __post_init__(self) -> None:
        total = sum(s.points for s in self.signals)
        if total < 0 or total > 100:
            raise ValueError(
                f"score {total} outside [0,100] for {self.candidate.registrable} "
                f"signals={[s.key for s in self.signals]}"
            )
        object.__setattr__(self, "score", total)


class Resolver(Protocol):
    def lookup(self, registrable: str) -> DnsFacts | None: ...
