"""Explicit, evidence-gated ownership classification (experimental only).

Reserved-domain status, lexical similarity, certificate SAN inclusion, DNS
resolution, shared hosting and unverified WHOIS organization strings are NOT
ownership evidence. Association strength and ownership are separate facts.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Mapping

from core.normalize import registrable_domain, to_ascii

from tests.cp92e.models import parse_timestamp

VERIFIED_OWNED = "VERIFIED_OWNED"
VERIFIED_AUTHORIZED = "VERIFIED_AUTHORIZED"
VERIFIED_NOT_OWNED = "VERIFIED_NOT_OWNED"
UNKNOWN = "UNKNOWN"
CONFLICTED = "CONFLICTED"

STATES = (
    VERIFIED_OWNED, VERIFIED_AUTHORIZED, VERIFIED_NOT_OWNED, UNKNOWN, CONFLICTED
)

# Only these evidence types can establish a verified ownership state.
VERIFIED_TYPES = frozenset({
    "OWNER_INVENTORY", "DOMAIN_CONTROL", "ORGANIZATIONAL_REGISTRY",
    "AUTHORIZED_CONFIRMATION", "OWNER_EXCLUSION",
})
OWNED_TYPES = frozenset({"OWNER_INVENTORY", "DOMAIN_CONTROL", "ORGANIZATIONAL_REGISTRY"})
AUTHORIZED_TYPES = frozenset({"AUTHORIZED_CONFIRMATION"})
NOT_OWNED_TYPES = frozenset({"OWNER_EXCLUSION"})

NON_EVIDENCE_TYPES = frozenset({
    "CERTIFICATE_SAN", "DNS_RESOLUTION", "SHARED_HOSTING", "RDAP_ORG_UNVERIFIED",
    "RESERVED_STATUS", "SIBLING_TLD", "PROVIDER_FAILURE", "LEXICAL_SIMILARITY",
})

# RFC 2606 / RFC 6761 special-use names. Reserved != owned.
RESERVED_DOMAINS = frozenset({
    "example.com", "example.net", "example.org", "test", "invalid", "localhost",
})
RESERVED_SUFFIXES = (".test", ".invalid", ".localhost")

MAX_EVIDENCE_AGE_DAYS = 365


@dataclass(frozen=True)
class OwnershipEvidence:
    domain: str
    evidence_type: str
    claimed_state: str
    source: str
    collected_at: str
    observed_at: str | None = None
    provenance: Mapping[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.domain or not self.source:
            raise ValueError("domain and source are required")
        if parse_timestamp(self.collected_at) is None:
            raise ValueError("collected_at must be a valid timestamp")
        if self.observed_at is not None and parse_timestamp(self.observed_at) is None:
            raise ValueError("observed_at must be valid or None")

    def fresh(self, *, now: str, max_age_days: int = MAX_EVIDENCE_AGE_DAYS) -> bool:
        collected = parse_timestamp(self.collected_at)
        now_dt = parse_timestamp(now)
        if collected is None or now_dt is None:
            return False
        return now_dt - collected <= timedelta(days=max_age_days)


def _key(domain: str) -> str:
    return registrable_domain(to_ascii(domain).lower())


def classify(domain: str, evidence: tuple[OwnershipEvidence, ...], *,
              now: str) -> dict:
    """Return ownership state plus the evidence considered."""
    key = _key(domain)
    relevant = [item for item in evidence if _key(item.domain) == key]
    fresh = [item for item in relevant if item.fresh(now=now)]
    stale = [item for item in relevant if not item.fresh(now=now)]

    verified = [item for item in fresh if item.evidence_type in VERIFIED_TYPES]
    owned = [item for item in verified if item.evidence_type in OWNED_TYPES]
    authorized = [item for item in verified if item.evidence_type in AUTHORIZED_TYPES]
    not_owned = [item for item in verified if item.evidence_type in NOT_OWNED_TYPES]

    if owned and not_owned:
        state = CONFLICTED
    elif owned:
        state = VERIFIED_OWNED
    elif authorized:
        state = VERIFIED_AUTHORIZED
    elif not_owned:
        state = VERIFIED_NOT_OWNED
    else:
        state = UNKNOWN

    return {
        "domain": domain,
        "registrable": key,
        "state": state,
        "trusted_evidence": [item.evidence_type for item in verified],
        "stale_evidence": [item.evidence_type for item in stale],
        "ignored_non_evidence": [
            item.evidence_type for item in relevant
            if item.evidence_type in NON_EVIDENCE_TYPES
        ],
        "reserved_name": key in RESERVED_DOMAINS
        or key.endswith(RESERVED_SUFFIXES),
        "note": "Reserved-name status is not ownership evidence.",
    }
