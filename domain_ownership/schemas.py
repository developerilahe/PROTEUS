"""API contracts for tenant domain ownership management."""
from __future__ import annotations

import uuid
from datetime import datetime

from pydantic import BaseModel, Field


class DomainCreateRequest(BaseModel):
    domain: str = Field(min_length=3, max_length=253)


class VerifyRequest(BaseModel):
    challenge_id: uuid.UUID


class DomainPublic(BaseModel):
    id: uuid.UUID
    organization_id: uuid.UUID
    domain: str
    normalized_domain: str
    scope: str
    verification_status: str
    verification_method: str | None = None
    verified_at: datetime | None = None
    verification_expires_at: datetime | None = None
    last_checked_at: datetime | None = None
    created_at: datetime
    revoked_at: datetime | None = None


class VerificationChallengePublic(BaseModel):
    challenge_id: uuid.UUID
    domain_id: uuid.UUID
    dns_record_type: str = "TXT"
    dns_record_name: str
    dns_record_value: str
    expires_at: datetime
    attempts_remaining: int


class VerifyResult(BaseModel):
    verified: bool
    reason: str
    status: str | None = None
    verification_expires_at: datetime | None = None


class AuditPublic(BaseModel):
    id: uuid.UUID
    action: str
    outcome: str
    reason_code: str | None = None
    detail: dict[str, str]
    created_at: datetime
