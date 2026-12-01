"""Bounded experimental models for DNS TXT ownership verification."""
from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Mapping

PENDING = "PENDING"
VERIFIED = "VERIFIED"
EXPIRED = "EXPIRED"
CANCELLED = "CANCELLED"
FAILED = "FAILED"
CHALLENGE_STATES = (PENDING, VERIFIED, EXPIRED, CANCELLED, FAILED)

VERIFIED_OWNED = "VERIFIED_OWNED"
VERIFIED_AUTHORIZED = "VERIFIED_AUTHORIZED"
VERIFIED_NOT_OWNED = "VERIFIED_NOT_OWNED"
UNKNOWN = "UNKNOWN"
CONFLICTED = "CONFLICTED"
OWNERSHIP_STATES = (
    VERIFIED_OWNED, VERIFIED_AUTHORIZED, VERIFIED_NOT_OWNED, UNKNOWN, CONFLICTED
)


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass(frozen=True)
class OrganizationDomain:
    id: uuid.UUID
    organization_id: uuid.UUID
    normalized_domain: str
    display_domain: str
    scope: str                       # apex | subdomain
    status: str = UNKNOWN
    verification_method: str | None = None
    verified_at: str | None = None
    verification_expires_at: str | None = None
    last_checked_at: str | None = None
    created_by: uuid.UUID | None = None
    created_at: str = field(default_factory=now_iso)
    updated_at: str = field(default_factory=now_iso)
    revoked_at: str | None = None


@dataclass(frozen=True)
class VerificationChallenge:
    id: uuid.UUID
    organization_id: uuid.UUID
    organization_domain_id: uuid.UUID
    normalized_domain: str
    dns_record_name: str             # server-controlled
    token_digest: str                # keyed digest; plaintext never stored
    created_at: str
    expires_at: str
    status: str = PENDING
    attempt_count: int = 0
    completed_at: str | None = None
    cancelled_at: str | None = None


@dataclass(frozen=True)
class DnsTxtRecord:
    name: str
    strings: tuple[str, ...]
    kind: str = "TXT"                # TXT | CNAME


@dataclass(frozen=True)
class OwnershipEvidence:
    id: uuid.UUID
    organization_id: uuid.UUID
    organization_domain_id: uuid.UUID
    evidence_type: str
    evidence_reference: str
    observed_at: str
    collected_at: str
    expires_at: str | None
    provenance: Mapping[str, str]
    verification_method: str


@dataclass(frozen=True)
class AuditEvent:
    id: uuid.UUID
    organization_id: uuid.UUID
    actor_user_id: uuid.UUID | None
    action: str
    domain: str
    outcome: str
    recorded_at: str
    detail: Mapping[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "id": str(self.id),
            "organization_id": str(self.organization_id),
            "actor_user_id": str(self.actor_user_id) if self.actor_user_id else None,
            "action": self.action,
            "domain": self.domain,
            "outcome": self.outcome,
            "recorded_at": self.recorded_at,
            "detail": dict(sorted(self.detail.items())),
        }
