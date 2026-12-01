"""Tenant-isolated experimental ownership registry with auditable transitions."""
from __future__ import annotations

import threading
import uuid
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from typing import Iterable

from . import challenge as challenges
from . import domain as domain_rules
from . import fake_dns, models

REVERIFICATION_DAYS = 90          # proposed default; owner approval required
EVIDENCE_GRACE_DAYS = 7


def _parse(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


class OwnershipRegistry:
    """In-memory prototype. No production database or RLS is created."""

    def __init__(self) -> None:
        self._domains: dict[tuple[uuid.UUID, uuid.UUID], models.OrganizationDomain] = {}
        self._challenges: dict[uuid.UUID, models.VerificationChallenge] = {}
        self._evidence: list[models.OwnershipEvidence] = []
        self._audit: list[models.AuditEvent] = []
        self._lock = threading.RLock()

    # -- tenant-scoped reads -------------------------------------------------
    def list_domains(self, organization_id: uuid.UUID) -> list[models.OrganizationDomain]:
        with self._lock:
            return [
                item for (org, _), item in self._domains.items()
                if org == organization_id
            ]

    def get_domain(self, organization_id: uuid.UUID,
                   domain_id: uuid.UUID) -> models.OrganizationDomain | None:
        with self._lock:
            return self._domains.get((organization_id, domain_id))

    def audit(self, organization_id: uuid.UUID) -> list[models.AuditEvent]:
        with self._lock:
            return [item for item in self._audit if item.organization_id == organization_id]

    # -- writes --------------------------------------------------------------
    def add_domain(self, organization_id: uuid.UUID, raw_domain: str,
                   *, created_by: uuid.UUID, now: str | None = None,
                   allow_reserved: bool = False) -> models.OrganizationDomain:
        checked = domain_rules.check(raw_domain, allow_reserved=allow_reserved)
        if checked.rejected:
            raise ValueError(f"invalid domain: {checked.reason}")
        stamp = now or models.now_iso()
        record = models.OrganizationDomain(
            id=uuid.uuid4(), organization_id=organization_id,
            normalized_domain=checked.domain, display_domain=raw_domain.strip(),
            scope=checked.scope, created_by=created_by,
            created_at=stamp, updated_at=stamp,
        )
        with self._lock:
            for existing in self._domains.values():
                if (existing.organization_id == organization_id
                        and existing.normalized_domain == checked.domain):
                    raise ValueError("domain already exists for organization")
            self._domains[(organization_id, record.id)] = record
            self._log(organization_id, created_by, "domain.add", checked.domain,
                      "accepted", stamp, {"scope": checked.scope})
        return record

    def issue_challenge(self, organization_id: uuid.UUID, domain_id: uuid.UUID,
                        *, server_key: bytes, now: str | None = None,
                        actor: uuid.UUID | None = None) -> challenges.IssuedChallenge:
        stamp = now or models.now_iso()
        with self._lock:
            record = self.get_domain(organization_id, domain_id)
            if record is None:
                raise LookupError("domain not found in organization")
            hour_ago = _parse(stamp) - timedelta(hours=1)
            recent = [
                item for item in self._challenges.values()
                if item.organization_id == organization_id
                and _parse(item.created_at) >= hour_ago
            ]
            if sum(1 for item in recent
                   if item.normalized_domain == record.normalized_domain) >= (
                challenges.MAX_CHALLENGES_PER_DOMAIN_PER_HOUR
            ):
                raise ValueError("domain challenge rate limit exceeded")
            if len(recent) >= challenges.MAX_CHALLENGES_PER_ORG_PER_HOUR:
                raise ValueError("organization challenge rate limit exceeded")
            active = [
                item for item in self._challenges.values()
                if item.organization_id == organization_id
                and item.normalized_domain == record.normalized_domain
                and item.status == models.PENDING
                and not challenges.expired(item, now=stamp)
            ]
            if len(active) >= 1:
                raise ValueError("an active challenge already exists; rotate instead")
            issued = challenges.issue(
                organization_id, record, server_key=server_key, now=stamp
            )
            self._challenges[issued.challenge.id] = issued.challenge
            self._log(organization_id, actor, "challenge.issue",
                      record.normalized_domain, "issued", stamp,
                      {"challenge_id": str(issued.challenge.id),
                       "dns_record_name": issued.challenge.dns_record_name})
            return issued

    def rotate_challenge(self, organization_id: uuid.UUID, domain_id: uuid.UUID,
                         *, server_key: bytes, actor: uuid.UUID | None = None,
                         now: str | None = None) -> challenges.IssuedChallenge:
        stamp = now or models.now_iso()
        with self._lock:
            for item in list(self._challenges.values()):
                if (item.organization_id == organization_id
                        and item.normalized_domain == self._require_domain(
                            organization_id, domain_id).normalized_domain
                        and item.status == models.PENDING):
                    self._challenges[item.id] = challenges.cancel(item, now=stamp)
            return self.issue_challenge(
                organization_id, domain_id, server_key=server_key,
                now=stamp, actor=actor,
            )

    def _require_domain(self, organization_id: uuid.UUID,
                        domain_id: uuid.UUID) -> models.OrganizationDomain:
        record = self.get_domain(organization_id, domain_id)
        if record is None:
            raise LookupError("domain not found in organization")
        return record

    def verify(self, organization_id: uuid.UUID, domain_id: uuid.UUID,
               txt_value: str, *, server_key: bytes,
               resolver: fake_dns.FakeDnsResolver,
               actor: uuid.UUID | None = None,
               now: str | None = None) -> dict:
        """Verify one challenge. Concurrency-safe and idempotent on success."""
        stamp = now or models.now_iso()
        with self._lock:
            record = self._require_domain(organization_id, domain_id)
            pending = [
                item for item in self._challenges.values()
                if item.organization_id == organization_id
                and item.normalized_domain == record.normalized_domain
                and item.status == models.PENDING
            ]
            if not pending:
                self._log(organization_id, actor, "domain.verify",
                          record.normalized_domain, "no_pending_challenge", stamp)
                return {"verified": False, "reason": "NO_PENDING_CHALLENGE"}
            current = pending[-1]
            if challenges.expired(current, now=stamp):
                self._challenges[current.id] = challenges.mark_expired(current)
                self._log(organization_id, actor, "domain.verify",
                          record.normalized_domain, "expired", stamp)
                return {"verified": False, "reason": "CHALLENGE_EXPIRED"}

            self._challenges[current.id] = replace(
                current, attempt_count=current.attempt_count + 1
            )
            if current.attempt_count >= challenges.MAX_ATTEMPTS:
                self._challenges[current.id] = replace(
                    self._challenges[current.id], status=models.FAILED
                )
                self._log(organization_id, actor, "domain.verify",
                          record.normalized_domain, "attempt_limit", stamp)
                return {"verified": False, "reason": "ATTEMPT_LIMIT"}

            lookup = resolver.txt(current.dns_record_name)
            if lookup.inconclusive:
                self._log(organization_id, actor, "domain.verify",
                          record.normalized_domain, "lookup_inconclusive", stamp,
                          {"error_class": lookup.error_class or lookup.status})
                return {"verified": False, "reason": "DNS_INCONCLUSIVE"}
            if lookup.status != "OK":
                self._log(organization_id, actor, "domain.verify",
                          record.normalized_domain, lookup.status.lower(), stamp)
                return {"verified": False, "reason": "DNS_" + lookup.status}
            if not lookup.values:
                self._log(organization_id, actor, "domain.verify",
                          record.normalized_domain, "propagation_pending", stamp)
                return {"verified": False, "reason": "DNS_PROPAGATION_PENDING"}
            if not any(challenges.matches(current, value, server_key=server_key)
                       for value in lookup.values):
                self._log(organization_id, actor, "domain.verify",
                          record.normalized_domain, "token_mismatch", stamp)
                return {"verified": False, "reason": "TOKEN_MISMATCH"}

            # Single-use, idempotent completion.
            completed = replace(
                current, status=models.VERIFIED, completed_at=stamp
            )
            self._challenges[current.id] = completed
            expires = (_parse(stamp) + timedelta(days=REVERIFICATION_DAYS)).isoformat()
            self._domains[(organization_id, domain_id)] = replace(
                record, status=models.VERIFIED_OWNED,
                verification_method="dns-txt", verified_at=stamp,
                verification_expires_at=expires, last_checked_at=stamp,
                updated_at=stamp,
            )
            self._evidence.append(models.OwnershipEvidence(
                id=uuid.uuid4(), organization_id=organization_id,
                organization_domain_id=domain_id,
                evidence_type="DOMAIN_CONTROL",
                evidence_reference=completed.dns_record_name,
                observed_at=stamp, collected_at=stamp,
                expires_at=expires,
                provenance={"source": "dns-txt", "challenge_id": str(current.id)},
                verification_method="dns-txt",
            ))
            self._resolve_conflicts(record.normalized_domain, stamp)
            self._log(organization_id, actor, "domain.verify",
                      record.normalized_domain, "verified", stamp,
                      {"challenge_id": str(current.id)})
            return {"verified": True, "reason": "VERIFIED",
                    "expires_at": expires}

    def _resolve_conflicts(self, normalized: str, now: str) -> None:
        verified = [
            (key, item) for key, item in self._domains.items()
            if item.normalized_domain == normalized
            and item.status in {models.VERIFIED_OWNED, models.VERIFIED_AUTHORIZED}
        ]
        if len(verified) <= 1:
            return
        for key, item in verified:
            self._domains[key] = replace(
                item, status=models.CONFLICTED, updated_at=now
            )
            self._log(key[0], None, "ownership.conflict", normalized,
                      "conflicted", now)

    def state(self, organization_id: uuid.UUID, domain_id: uuid.UUID,
              *, now: str | None = None) -> str:
        stamp = now or models.now_iso()
        record = self._require_domain(organization_id, domain_id)
        if record.status == models.CONFLICTED:
            return models.CONFLICTED
        if record.status in {models.VERIFIED_OWNED, models.VERIFIED_AUTHORIZED}:
            if (record.verification_expires_at
                    and _parse(stamp) >= _parse(record.verification_expires_at)):
                return models.UNKNOWN
            return record.status
        return models.UNKNOWN

    def state_for_domain(self, organization_id: uuid.UUID,
                         normalized_domain: str,
                         *, now: str | None = None) -> str:
        stamp = now or models.now_iso()
        matches = [
            item for item in self.list_domains(organization_id)
            if item.normalized_domain == normalized_domain
        ]
        if not matches:
            return models.UNKNOWN
        return self.state(organization_id, matches[0].id, now=stamp)

    def authorize(self, organization_id: uuid.UUID, domain_id: uuid.UUID,
                  *, actor: uuid.UUID | None = None,
                  now: str | None = None) -> models.OrganizationDomain:
        stamp = now or models.now_iso()
        with self._lock:
            record = self._require_domain(organization_id, domain_id)
            updated = replace(
                record, status=models.VERIFIED_AUTHORIZED,
                verification_method="owner-confirmation", verified_at=stamp,
                verification_expires_at=(
                    _parse(stamp) + timedelta(days=REVERIFICATION_DAYS)
                ).isoformat(), updated_at=stamp,
            )
            self._domains[(organization_id, domain_id)] = updated
            self._resolve_conflicts(record.normalized_domain, stamp)
            self._log(organization_id, actor, "domain.authorize",
                      record.normalized_domain, "authorized", stamp)
            return updated

    def revoke(self, organization_id: uuid.UUID, domain_id: uuid.UUID,
               *, actor: uuid.UUID | None = None,
               now: str | None = None) -> models.OrganizationDomain:
        stamp = now or models.now_iso()
        with self._lock:
            record = self._require_domain(organization_id, domain_id)
            updated = replace(
                record, status=models.UNKNOWN, verification_method=None,
                revoked_at=stamp, updated_at=stamp,
            )
            self._domains[(organization_id, domain_id)] = updated
            for item in list(self._challenges.values()):
                if (item.organization_id == organization_id
                        and item.normalized_domain == record.normalized_domain
                        and item.status == models.PENDING):
                    self._challenges[item.id] = challenges.cancel(item, now=stamp)
            self._log(organization_id, actor, "domain.revoke",
                      record.normalized_domain, "revoked", stamp)
            return updated

    def _log(self, organization_id: uuid.UUID, actor: uuid.UUID | None,
             action: str, domain: str, outcome: str, recorded_at: str,
             detail: dict[str, str] | None = None) -> None:
        self._audit.append(models.AuditEvent(
            id=uuid.uuid4(), organization_id=organization_id,
            actor_user_id=actor, action=action, domain=domain,
            outcome=outcome, recorded_at=recorded_at, detail=detail or {},
        ))

    def challenge_by_id(self, organization_id: uuid.UUID,
                        challenge_id: uuid.UUID) -> models.VerificationChallenge | None:
        with self._lock:
            item = self._challenges.get(challenge_id)
            return item if item and item.organization_id == organization_id else None

    def challenges_for(self, organization_id: uuid.UUID,
                       domain: str) -> Iterable[models.VerificationChallenge]:
        with self._lock:
            return [
                item for item in self._challenges.values()
                if item.organization_id == organization_id
                and item.normalized_domain == domain
            ]
