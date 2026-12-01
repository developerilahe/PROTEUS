"""Domain ownership persistence and DNS TXT verification service."""
from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import ipaddress
import os
import re
import secrets
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import select, text, update
from sqlalchemy.ext.asyncio import AsyncSession

from core.normalize import MULTI_PART_SUFFIXES, is_valid_domain, registrable_domain, to_ascii
from db.models import (
    DomainVerificationAudit,
    DomainVerificationChallenge,
    OrganizationDomain,
    OwnershipEvidence,
)

MAX_LABEL_LENGTH = 63
MAX_DOMAIN_LENGTH = 253
TOKEN_BYTES = 32
CHALLENGE_TTL_HOURS = 24
MAX_ATTEMPTS = 3
VERIFICATION_DAYS = 90
TXT_PREFIX = "_proteus-verify."
TXT_VALUE_PREFIX = "proteus-verification="
RESERVED_NAMES = frozenset({
    "example.com", "example.net", "example.org", "test", "invalid", "localhost",
})
RESERVED_SUFFIXES = (".test", ".invalid", ".localhost", ".example")


def now_utc() -> datetime:
    return datetime.now(timezone.utc)


MIN_KEY_CHARS = 32


def key_issue() -> str | None:
    """Return a sanitized configuration problem, or None when keys are valid."""
    raw = os.environ.get("PROTEUS_DOMAIN_VERIFICATION_KEY", "").strip()
    if not raw:
        return "PROTEUS_DOMAIN_VERIFICATION_KEY is not configured"
    if len(raw) < MIN_KEY_CHARS:
        return "PROTEUS_DOMAIN_VERIFICATION_KEY is too short"
    previous = os.environ.get("PROTEUS_DOMAIN_VERIFICATION_PREVIOUS_KEY", "").strip()
    if previous and len(previous) < MIN_KEY_CHARS:
        return "PROTEUS_DOMAIN_VERIFICATION_PREVIOUS_KEY is too short"
    if previous and previous == raw:
        return "previous and active verification keys must differ"
    return None


def verification_keys() -> tuple[tuple[str, bytes], ...]:
    """Active key first, optional previous key for a bounded rotation window."""
    issue = key_issue()
    if issue:
        raise RuntimeError(issue)
    active = os.environ["PROTEUS_DOMAIN_VERIFICATION_KEY"].strip()
    keys: list[tuple[str, bytes]] = [
        (
            os.environ.get("PROTEUS_DOMAIN_VERIFICATION_KEY_ID", "active").strip() or "active",
            active.encode("utf-8"),
        )
    ]
    previous = os.environ.get("PROTEUS_DOMAIN_VERIFICATION_PREVIOUS_KEY", "").strip()
    if previous:
        keys.append((
            os.environ.get(
                "PROTEUS_DOMAIN_VERIFICATION_PREVIOUS_KEY_ID", "previous"
            ).strip() or "previous",
            previous.encode("utf-8"),
        ))
    return tuple(keys)


def server_key() -> bytes:
    return verification_keys()[0][1]


def digest(value: str, key: bytes) -> str:
    return hmac.new(key, value.encode("utf-8"), hashlib.sha256).hexdigest()


def matches_any_key(value: str, expected_digest: str) -> bool:
    """Constant-time comparison against active and previous keys."""
    return any(
        hmac.compare_digest(digest(value, key), expected_digest)
        for _, key in verification_keys()
    )


def normalize_domain(raw: str) -> tuple[str, str]:
    """Return (normalized ASCII domain, scope) or raise ValueError(reason)."""
    if not isinstance(raw, str):
        raise ValueError("INVALID_TYPE")
    candidate = raw.strip().rstrip(".").lower()
    if not candidate:
        raise ValueError("EMPTY")
    if "*" in candidate:
        raise ValueError("WILDCARD")
    try:
        ipaddress.ip_address(candidate)
        raise ValueError("IP_ADDRESS")
    except ValueError as exc:
        if str(exc) == "IP_ADDRESS":
            raise
    if candidate in {"localhost", "localhost.localdomain"}:
        raise ValueError("LOCALHOST")
    if len(candidate) > MAX_DOMAIN_LENGTH:
        raise ValueError("TOO_LONG")
    if any(len(label) > MAX_LABEL_LENGTH for label in candidate.split(".")):
        raise ValueError("LABEL_TOO_LONG")
    if len(candidate.split(".")) < 2 or candidate in MULTI_PART_SUFFIXES:
        raise ValueError("PUBLIC_SUFFIX_ONLY")
    if not is_valid_domain(candidate):
        raise ValueError("INVALID_DOMAIN")
    ascii_name = to_ascii(candidate).lower()
    if not is_valid_domain(ascii_name) or not re.fullmatch(r"[a-z0-9.-]+", ascii_name):
        raise ValueError("IDNA_INVALID")
    if ascii_name in RESERVED_NAMES or ascii_name.endswith(RESERVED_SUFFIXES):
        raise ValueError("RESERVED_NAME")
    registrable = registrable_domain(ascii_name)
    if not is_valid_domain(registrable):
        raise ValueError("PUBLIC_SUFFIX_ONLY")
    return ascii_name, ("apex" if ascii_name == registrable else "subdomain")


def effective_status(record: OrganizationDomain, *, now: datetime | None = None) -> str:
    """Expiration is enforced on reads; no cleanup job is required."""
    current = now or now_utc()
    if record.verification_status in {"VERIFIED_OWNED", "VERIFIED_AUTHORIZED"}:
        if record.verification_expires_at is None:
            return "UNKNOWN"
        expires = record.verification_expires_at
        if expires.tzinfo is None:
            expires = expires.replace(tzinfo=timezone.utc)
        if current >= expires:
            return "UNKNOWN"
    return record.verification_status


async def conflict_exists(db: AsyncSession, *, normalized_domain: str,
                          org_id: uuid.UUID) -> bool:
    """Check the claim index without exposing another tenant's records."""
    return bool(await db.scalar(
        text("SELECT public.domain_conflict_exists(:domain, :org)"),
        {"domain": normalized_domain, "org": str(org_id)},
    ))


async def audit(db: AsyncSession, *, org_id: uuid.UUID, domain_id: uuid.UUID | None,
                actor: uuid.UUID | None, action: str, outcome: str,
                reason: str | None = None,
                detail: dict[str, str] | None = None) -> None:
    db.add(DomainVerificationAudit(
        id=uuid.uuid4(), organization_id=org_id,
        organization_domain_id=domain_id, actor_user_id=actor,
        action=action, outcome=outcome, reason_code=reason,
        detail=detail or {}, created_at=now_utc(),
    ))


async def add_domain(db: AsyncSession, *, org_id: uuid.UUID, raw: str,
                     actor: uuid.UUID) -> OrganizationDomain:
    normalized, scope = normalize_domain(raw)
    exists = await db.scalar(
        select(OrganizationDomain.id).where(
            OrganizationDomain.organization_id == org_id,
            OrganizationDomain.normalized_domain == normalized,
        )
    )
    if exists is not None:
        raise ValueError("DOMAIN_EXISTS")
    record = OrganizationDomain(
        id=uuid.uuid4(), organization_id=org_id,
        normalized_domain=normalized, display_domain=raw.strip(), scope=scope,
        created_by=actor, created_at=now_utc(), updated_at=now_utc(),
    )
    db.add(record)
    await db.flush()
    await audit(db, org_id=org_id, domain_id=record.id, actor=actor,
                action="domain.created", outcome="accepted",
                detail={"scope": scope, "domain": normalized})
    await db.flush()
    return record


async def issue_challenge(db: AsyncSession, *, org_id: uuid.UUID,
                          domain_id: uuid.UUID, actor: uuid.UUID) -> dict:
    record = await db.get(OrganizationDomain, domain_id)
    if record is None or record.organization_id != org_id:
        raise LookupError("DOMAIN_NOT_FOUND")
    active = await db.scalar(
        select(DomainVerificationChallenge.id).where(
            DomainVerificationChallenge.organization_domain_id == domain_id,
            DomainVerificationChallenge.organization_id == org_id,
            DomainVerificationChallenge.status == "PENDING",
            DomainVerificationChallenge.expires_at > now_utc(),
        )
    )
    if active is not None:
        raise ValueError("ACTIVE_CHALLENGE_EXISTS")
    token = base64.urlsafe_b64encode(secrets.token_bytes(TOKEN_BYTES)).decode().rstrip("=")
    txt_value = f"{TXT_VALUE_PREFIX}{token}"
    challenge = DomainVerificationChallenge(
        id=uuid.uuid4(), organization_id=org_id, organization_domain_id=domain_id,
        token_digest=digest(txt_value, server_key()),
        dns_record_name=TXT_PREFIX + record.normalized_domain,
        created_at=now_utc(), expires_at=now_utc() + timedelta(hours=CHALLENGE_TTL_HOURS),
        status="PENDING", attempt_count=0,
    )
    db.add(challenge)
    await audit(db, org_id=org_id, domain_id=domain_id, actor=actor,
                action="challenge.created", outcome="issued",
                detail={"challenge_id": str(challenge.id),
                        "dns_record_name": challenge.dns_record_name})
    await db.flush()
    return {
        "challenge_id": challenge.id,
        "domain_id": domain_id,
        "dns_record_type": "TXT",
        "dns_record_name": challenge.dns_record_name,
        "dns_record_value": txt_value,
        "expires_at": challenge.expires_at,
        "attempts_remaining": MAX_ATTEMPTS,
    }


async def _challenge_reason(db: AsyncSession, *, org_id: uuid.UUID,
                            domain_id: uuid.UUID) -> str:
    row = await db.scalar(
        select(DomainVerificationChallenge).where(
            DomainVerificationChallenge.organization_domain_id == domain_id,
            DomainVerificationChallenge.organization_id == org_id,
        ).order_by(DomainVerificationChallenge.created_at.desc())
    )
    if row is None:
        return "NO_CHALLENGE"
    if row.status == "VERIFIED":
        return "ALREADY_VERIFIED"
    if row.status == "CANCELLED":
        return "CHALLENGE_CANCELLED"
    if row.status == "FAILED" or row.attempt_count >= MAX_ATTEMPTS:
        return "ATTEMPT_LIMIT"
    return "CHALLENGE_EXPIRED"


async def verify(db: AsyncSession, *, org_id: uuid.UUID, domain_id: uuid.UUID,
                 challenge_id: uuid.UUID, resolver: Any,
                 actor: uuid.UUID | None = None) -> dict:
    """Atomic, single-use verification with stale-lookup protection."""
    record = await db.get(OrganizationDomain, domain_id)
    if record is None or record.organization_id != org_id:
        raise LookupError("DOMAIN_NOT_FOUND")

    now = now_utc()
    claimed = await db.execute(
        update(DomainVerificationChallenge)
        .where(
            DomainVerificationChallenge.id == challenge_id,
            DomainVerificationChallenge.organization_id == org_id,
            DomainVerificationChallenge.organization_domain_id == domain_id,
            DomainVerificationChallenge.status == "PENDING",
            DomainVerificationChallenge.expires_at > now,
            DomainVerificationChallenge.attempt_count < MAX_ATTEMPTS,
        )
        .values(attempt_count=DomainVerificationChallenge.attempt_count + 1)
        .returning(
            DomainVerificationChallenge.dns_record_name,
            DomainVerificationChallenge.token_digest,
        )
    )
    row = claimed.one_or_none()
    if row is None:
        reason = await _challenge_reason(db, org_id=org_id, domain_id=domain_id)
        await audit(db, org_id=org_id, domain_id=domain_id, actor=actor,
                    action="domain.verify", outcome="rejected", reason=reason)
        await db.commit()
        return {"verified": False, "reason": reason}

    dns_name, expected_digest = row
    await db.commit()  # persist attempt increment before external lookup
    # RLS settings are transaction-local; restore them after the commit.
    from tenancy.db_context import set_organization_context, set_user_context
    await set_organization_context(db, org_id)
    if actor is not None:
        await set_user_context(db, actor)

    lookup = await asyncio.to_thread(
        resolver.resolve_txt, dns_name, timeout=3.0
    )
    if lookup.status == "TIMEOUT":
        reason = "DNS_TIMEOUT"
    elif lookup.status == "TEMPORARY_FAILURE":
        reason = "DNS_TEMPORARY_FAILURE"
    elif lookup.status == "NOT_FOUND":
        reason = "RECORD_NOT_FOUND"
    else:
        reason = (
            "VERIFIED" if any(
                matches_any_key(value, expected_digest)
                for value in lookup.values
            ) else "TOKEN_MISMATCH"
        )

    # Re-check under row lock: rotation/revocation during lookup invalidates it.
    fresh = await db.scalar(
        select(DomainVerificationChallenge).where(
            DomainVerificationChallenge.id == challenge_id
        ).with_for_update()
    )
    if (fresh is None or fresh.status != "PENDING"
            or fresh.organization_id != org_id
            or fresh.organization_domain_id != domain_id):
        await audit(db, org_id=org_id, domain_id=domain_id, actor=actor,
                    action="domain.verify", outcome="rejected",
                    reason="CHALLENGE_INVALIDATED",
                    detail={"lookup_reason": reason})
        await db.commit()
        return {"verified": False, "reason": "CHALLENGE_INVALIDATED"}

    if reason != "VERIFIED":
        outcome = (
            "inconclusive" if lookup.status in {"TIMEOUT", "TEMPORARY_FAILURE"}
            else "failed"
        )
        await audit(db, org_id=org_id, domain_id=domain_id, actor=actor,
                    action="domain.verify", outcome=outcome, reason=reason)
        await db.commit()
        return {"verified": False, "reason": reason}

    fresh.status = "VERIFIED"
    fresh.completed_at = now_utc()
    record.verification_status = "VERIFIED_OWNED"
    record.verification_method = "dns-txt"
    record.verified_at = now_utc()
    record.verification_expires_at = now_utc() + timedelta(days=VERIFICATION_DAYS)
    record.last_checked_at = now_utc()
    record.updated_at = now_utc()
    db.add(OwnershipEvidence(
        id=uuid.uuid4(), organization_id=org_id,
        organization_domain_id=domain_id, evidence_type="DOMAIN_CONTROL",
        evidence_reference=fresh.dns_record_name,
        observed_at=now_utc(), collected_at=now_utc(),
        expires_at=record.verification_expires_at,
        provenance={"source": "dns-txt", "challenge_id": str(challenge_id)},
        verification_method="dns-txt",
    ))
    await audit(db, org_id=org_id, domain_id=domain_id, actor=actor,
                action="domain.verify", outcome="verified",
                reason="VERIFIED", detail={"challenge_id": str(challenge_id)})

    conflicted = bool((await db.scalar(
        text("SELECT public.register_domain_claim(:domain, :org, :status)"),
        {
            "domain": record.normalized_domain,
            "org": str(org_id),
            "status": "VERIFIED_OWNED",
        },
    )))
    if conflicted:
        record.verification_status = "CONFLICTED"
        record.updated_at = now_utc()
        db.add(OwnershipEvidence(
            id=uuid.uuid4(), organization_id=org_id,
            organization_domain_id=domain_id, evidence_type="CONFLICT",
            evidence_reference=fresh.dns_record_name,
            observed_at=now_utc(), collected_at=now_utc(),
            expires_at=None,
            provenance={"source": "cross_tenant_claim"},
            verification_method="dns-txt",
        ))
        await audit(db, org_id=org_id, domain_id=domain_id, actor=actor,
                    action="ownership.conflict", outcome="conflicted",
                    reason="CROSS_TENANT_CLAIM")
    await db.commit()
    return {
        "verified": True, "reason": "VERIFIED",
        "status": "CONFLICTED" if conflicted else "VERIFIED_OWNED",
        "verification_expires_at": record.verification_expires_at,
    }


async def rotate_challenge(db: AsyncSession, *, org_id: uuid.UUID,
                           domain_id: uuid.UUID, actor: uuid.UUID) -> dict:
    await db.execute(
        update(DomainVerificationChallenge)
        .where(
            DomainVerificationChallenge.organization_domain_id == domain_id,
            DomainVerificationChallenge.organization_id == org_id,
            DomainVerificationChallenge.status == "PENDING",
        )
        .values(status="CANCELLED", cancelled_at=now_utc())
    )
    await audit(db, org_id=org_id, domain_id=domain_id, actor=actor,
                action="challenge.rotated", outcome="cancelled")
    return await issue_challenge(db, org_id=org_id, domain_id=domain_id, actor=actor)


async def revoke(db: AsyncSession, *, org_id: uuid.UUID, domain_id: uuid.UUID,
                 actor: uuid.UUID) -> OrganizationDomain | None:
    record = await db.get(OrganizationDomain, domain_id)
    if record is None or record.organization_id != org_id:
        return None
    record.verification_status = "UNKNOWN"
    record.verification_method = None
    record.verified_at = None
    record.verification_expires_at = None
    record.revoked_at = now_utc()
    record.updated_at = now_utc()
    await db.execute(
        update(DomainVerificationChallenge)
        .where(
            DomainVerificationChallenge.organization_domain_id == domain_id,
            DomainVerificationChallenge.organization_id == org_id,
            DomainVerificationChallenge.status == "PENDING",
        )
        .values(status="CANCELLED", cancelled_at=now_utc())
    )
    await audit(db, org_id=org_id, domain_id=domain_id, actor=actor,
                action="domain.revoked", outcome="revoked")
    await db.flush()
    return record
