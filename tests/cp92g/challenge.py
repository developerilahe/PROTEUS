"""Cryptographically bound, single-use DNS TXT verification challenges."""
from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import uuid
from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone

from . import domain, models

TOKEN_BYTES = 32                 # 256 bits
DEFAULT_TTL_HOURS = 24
MAX_ATTEMPTS = 3
MAX_CHALLENGES_PER_DOMAIN_PER_HOUR = 5
MAX_CHALLENGES_PER_ORG_PER_HOUR = 10
TXT_PREFIX = "_proteus-verify."


@dataclass(frozen=True)
class IssuedChallenge:
    challenge: models.VerificationChallenge
    txt_value: str               # shown once; never persisted


def _parse(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def digest(token: str, server_key: bytes) -> str:
    return hmac.new(server_key, token.encode("utf-8"), hashlib.sha256).hexdigest()


def issue(organization_id: uuid.UUID, org_domain: models.OrganizationDomain,
          *, server_key: bytes, now: str | None = None,
          ttl_hours: int = DEFAULT_TTL_HOURS) -> IssuedChallenge:
    """Create a fresh 256-bit challenge bound to one org and one domain."""
    if org_domain.organization_id != organization_id:
        raise ValueError("domain does not belong to organization")
    checked = domain.check(org_domain.normalized_domain)
    if checked.rejected:
        raise ValueError(f"invalid domain: {checked.reason}")
    if not server_key:
        raise ValueError("server key required")
    issued = now or datetime.now(timezone.utc).isoformat()
    expires = (_parse(issued) + timedelta(hours=ttl_hours)).isoformat()
    token = base64.urlsafe_b64encode(secrets.token_bytes(TOKEN_BYTES)).decode().rstrip("=")
    txt_value = f"proteus-verification={token}"
    record_name = TXT_PREFIX + checked.domain
    challenge = models.VerificationChallenge(
        id=uuid.uuid4(), organization_id=organization_id,
        organization_domain_id=org_domain.id,
        normalized_domain=checked.domain, dns_record_name=record_name,
        token_digest=digest(txt_value, server_key),
        created_at=issued, expires_at=expires,
    )
    return IssuedChallenge(challenge, txt_value)


def expired(challenge: models.VerificationChallenge, *, now: str) -> bool:
    return _parse(now) >= _parse(challenge.expires_at)


def matches(challenge: models.VerificationChallenge, txt_value: str,
            *, server_key: bytes) -> bool:
    """Constant-time comparison of the keyed digest; no plaintext token stored."""
    candidate = digest(txt_value, server_key)
    return hmac.compare_digest(candidate, challenge.token_digest)


def cancel(challenge: models.VerificationChallenge, *, now: str) -> models.VerificationChallenge:
    if challenge.status != models.PENDING:
        raise ValueError("only pending challenges can be cancelled")
    return replace(challenge, status=models.CANCELLED, cancelled_at=now)


def mark_expired(challenge: models.VerificationChallenge) -> models.VerificationChallenge:
    return replace(challenge, status=models.EXPIRED)
