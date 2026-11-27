"""Typed, offline-only experimental discovery-source interface.

This is a design prototype. It is not imported by application runtime and it
does not register any new provider. Source confidence is never converted into
a probability of maliciousness.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Iterable, Mapping

from core.normalize import is_valid_domain, registrable_domain, to_ascii


@dataclass(frozen=True)
class CandidateObservation:
    domain: str
    source_id: str
    discovery_method: str
    observed_at: str
    collected_at: str
    brand_id: str | None = None
    brand_association: str | None = None
    source_confidence: str = "UNKNOWN"
    discovery_reason: str = ""
    verification_status: str = "UNVERIFIED"
    provenance: Mapping[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not is_valid_domain(self.domain):
            raise ValueError("invalid candidate domain")
        for stamp in (self.observed_at, self.collected_at):
            parsed = datetime.fromisoformat(stamp.replace("Z", "+00:00"))
            if parsed.tzinfo is None:
                raise ValueError("timestamps must be timezone-aware")

    @property
    def registrable(self) -> str:
        return registrable_domain(to_ascii(self.domain))

    def to_dict(self) -> dict:
        return {
            "domain": self.domain,
            "registrable": self.registrable,
            "source_id": self.source_id,
            "discovery_method": self.discovery_method,
            "observed_at": self.observed_at,
            "collected_at": self.collected_at,
            "brand_id": self.brand_id,
            "brand_association": self.brand_association,
            "source_confidence": self.source_confidence,
            "discovery_reason": self.discovery_reason,
            "verification_status": self.verification_status,
            "provenance": dict(sorted(self.provenance.items())),
        }


class DiscoverySource:
    """Interface only; production implementations require owner approval."""

    source_id = "abstract"

    def observe(self, brand: str, official_domain: str) -> list[CandidateObservation]:
        raise NotImplementedError


class OfflineFixtureSource(DiscoverySource):
    """Deterministic offline fixture used only by tests."""

    source_id = "offline-fixture"

    def __init__(self, observations: Iterable[CandidateObservation]) -> None:
        self._observations = tuple(observations)

    def observe(self, brand: str, official_domain: str) -> list[CandidateObservation]:
        return [item for item in self._observations
                if item.brand_id in {None, brand}]
