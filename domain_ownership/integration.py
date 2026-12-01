"""DIE-GAP-005 ownership integration helper (helper only; no production wiring).

This module is the read-only boundary between a scan job and the tenant's
verified domain inventory. It never activates a provider, never mutates
ownership rows and never holds a row lock across external work.

Design invariants
-----------------
* The organization id is supplied by the job owner, never by the scan request.
  Rows are selected by that id in one bounded statement; the tenant RLS context
  must already be applied by the caller (``set_organization_context``).
* Ownership states are exactly the states already modelled in
  ``domain_ownership/service.py``. No lexical inference, no global inventory,
  no private-suffix broadening and no new "benign" state is introduced.
* Scope is decided with ``core.identity`` canonical identities (ICANN PSL,
  strict UTS #46). A verified apex covers its descendants; a verified
  subdomain covers only that exact canonical host.
* Verified ownership is an *adjustment to one accusation class*, not an
  allowlist. Independently observed and corroborated abuse is always preserved.
  A generic login/payment form, brand content, an external form destination or
  any other inspection context is not independent compromise; those signals
  never create a maliciousness or compromise adjustment here.
"""
from __future__ import annotations

import uuid
from collections.abc import Awaitable, Callable, Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from types import MappingProxyType
from typing import Any

from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from core.identity import DomainIdentity, ValidationStatus, parse_domain_identity
from db.models import OrganizationDomain
from domain_ownership import service as ownership_service

MAX_DOMAINS = 2000
MAX_ROWS = 1000

UNKNOWN = "UNKNOWN"
CONFLICTED = "CONFLICTED"
NOT_OWNED = "VERIFIED_NOT_OWNED"
PROTECTED_RELATIONSHIPS = frozenset({"VERIFIED_OWNED", "VERIFIED_AUTHORIZED"})
RELATIONSHIPS = frozenset({*PROTECTED_RELATIONSHIPS, NOT_OWNED, CONFLICTED, UNKNOWN})
LOOKUP_FAILED = "LOOKUP_FAILED"


class EvidenceState(str, Enum):
    """Threat-evidence classification supplied by the caller, never inferred."""

    NONE = "NONE"
    UNSUPPORTED_EXTERNAL_SELF_IMPERSONATION = "UNSUPPORTED_EXTERNAL_SELF_IMPERSONATION"
    INDEPENDENT_COMPROMISE = "INDEPENDENT_COMPROMISE"


# Inspection context describes page content; it is not corroborated abuse.
# These caller-supplied values must never be read as INDEPENDENT_COMPROMISE.
CONTEXT_ONLY_EVIDENCE_STATES = frozenset({
    "GENERIC_LOGIN", "LOGIN_FORM", "CREDENTIAL_FORM", "PAYMENT_FORM",
    "BRAND_CONTENT", "EXTERNAL_FORM_ACTION", "EXTERNAL_FORM_DESTINATION",
})
REASON_CONTEXT_ONLY = "CONTEXT_ONLY_NOT_INDEPENDENT_ABUSE"

ConflictChecker = Callable[..., Awaitable[bool]]


@dataclass(frozen=True, slots=True)
class OwnershipDecision:
    """One tenant-scoped, canonical-domain relationship decision."""

    canonical_domain: str
    relationship: str = UNKNOWN
    in_scope: bool = False
    expired: bool = False
    revoked: bool = False
    conflicted: bool = False
    basis_domain: str | None = None


@dataclass(frozen=True, slots=True)
class OwnershipContext:
    """Immutable snapshot of the job org's applicable ownership decisions."""

    organization_id: uuid.UUID
    decisions: Mapping[str, OwnershipDecision] = MappingProxyType({})
    available: bool = True
    unavailable_reason: str | None = None
    captured_at: datetime | None = None

    def decision_for(self, domain: str) -> OwnershipDecision:
        """Return the snapshot decision, or an explicit UNKNOWN outside it."""
        key = _canonical_key(domain)
        return self.decisions.get(
            key, OwnershipDecision(canonical_domain=key, relationship=UNKNOWN)
        )


@dataclass(frozen=True, slots=True)
class OwnershipAdjustment:
    """Explicit, narrow effect of ownership on one threat-evidence decision."""

    suppress_self_impersonation: bool
    preserve_compromise: bool
    abstain_ownership: bool
    evidence_based: bool
    reason_code: str


@dataclass(frozen=True, slots=True)
class _Observation:
    rank: int
    relationship: str
    expired: bool
    revoked: bool
    conflicted: bool
    specificity: int
    basis_domain: str


_RANK_CONFLICT = 4
_RANK_NOT_OWNED = 3
_RANK_PROTECTED = 2
_RANK_STALE = 1
_RANK_UNKNOWN = 0


def _canonical_key(raw: str) -> str:
    """Canonical A-label key; rejected input is never silently rewritten."""
    if not isinstance(raw, str):
        return ""
    identity = parse_domain_identity(raw, private=False)
    return identity.canonical_hostname or raw


def _is_expired(record: Any, now: datetime) -> bool:
    expires = getattr(record, "verification_expires_at", None)
    if expires is None:
        return False
    if expires.tzinfo is None:
        expires = expires.replace(tzinfo=timezone.utc)
    return now >= expires


def _covers(verified: DomainIdentity, candidate: DomainIdentity, *, scope: str) -> bool:
    """Exact canonical identity, or label-wise apex-to-descendant coverage."""
    if verified.validation is not ValidationStatus.VALID:
        return False
    if candidate.validation is not ValidationStatus.VALID:
        return False
    if verified.canonical_hostname == candidate.canonical_hostname:
        return True
    # A delegated subdomain never authorizes its parent, siblings or children.
    if scope != "apex":
        return False
    # A suffix is not an owned apex. github.io (a PSL private suffix), co.uk and
    # similar hosting/public suffixes may not cover independently operated
    # tenants beneath them: DNS suffix equality is not legal authorization.
    # The private-scope registrable domain must equal this hostname; for a
    # suffix such as github.io it is None, so apex coverage is refused while
    # exact-host coverage above is preserved.
    verified_private = parse_domain_identity(verified.canonical_hostname, private=True)
    if (
        verified_private.validation is not ValidationStatus.VALID
        or verified_private.private_registrable_domain != verified.canonical_hostname
    ):
        return False
    if verified.icann_registrable_domain is None:
        return False
    if verified.canonical_hostname != verified.icann_registrable_domain:
        return False
    if candidate.icann_registrable_domain != verified.icann_registrable_domain:
        return False
    labels = verified.labels
    return (
        len(candidate.labels) > len(labels)
        and candidate.labels[-len(labels):] == labels
    )


async def _batch_conflict_flags(
    db: AsyncSession, organization_id: uuid.UUID, domains: list[str]
) -> dict[str, bool]:
    """One bounded call to the same definer function used by
    ``service.conflict_exists``; no per-candidate statement and no disclosure
    of another tenant's records (the function returns only a boolean).
    """
    if not domains:
        return {}
    result = await db.execute(
        text(
            "SELECT requested.domain, "
            "public.domain_conflict_exists(requested.domain, :org) "
            "FROM unnest(CAST(:domains AS text[])) AS requested(domain)"
        ),
        {"org": str(organization_id), "domains": domains},
    )
    return {str(row[0]): bool(row[1]) for row in result}


async def load_ownership_context(
    db: AsyncSession,
    organization_id: uuid.UUID,
    domains: Iterable[str],
    *,
    now: datetime | None = None,
    conflict_checker: ConflictChecker | None = None,
) -> OwnershipContext:
    """Load one snapshot of applicable tenant ownership decisions.

    ``organization_id`` must be the authorized job org id. ``conflict_checker``
    may be set to ``domain_ownership.service.conflict_exists`` for a
    single-domain check; the default batches the same conflict function into
    one statement.
    """
    if not isinstance(organization_id, uuid.UUID):
        raise ValueError("organization_id must be the authorized job UUID")

    current = now or ownership_service.now_utc()
    candidates: dict[str, DomainIdentity] = {}
    lookup_keys: set[str] = set()
    for raw in list(domains)[:MAX_DOMAINS]:
        key = _canonical_key(raw)
        if not key or key in candidates:
            continue
        identity = parse_domain_identity(raw, private=False)
        candidates[key] = identity
        lookup_keys.add(key)
        if identity.icann_registrable_domain:
            lookup_keys.add(identity.icann_registrable_domain)

    try:
        rows = (
            await db.execute(
                select(OrganizationDomain)
                .where(
                    OrganizationDomain.organization_id == organization_id,
                    OrganizationDomain.normalized_domain.in_(sorted(lookup_keys)),
                )
                .order_by(OrganizationDomain.normalized_domain)
                .limit(MAX_ROWS)
            )
        ).scalars().all()

        verified_domains = sorted({
            row.normalized_domain for row in rows
            if getattr(row, "organization_id", None) == organization_id
            and ownership_service.effective_status(row, now=current) in PROTECTED_RELATIONSHIPS
            and getattr(row, "revoked_at", None) is None
            and not _is_expired(row, current)
        })
        if conflict_checker is None:
            conflicts = await _batch_conflict_flags(db, organization_id, verified_domains)
        else:
            conflicts = {
                domain: bool(await conflict_checker(
                    db, normalized_domain=domain, org_id=organization_id
                ))
                for domain in verified_domains
            }

        observations: dict[str, list[_Observation]] = {key: [] for key in candidates}
        for row in rows:
            if getattr(row, "organization_id", None) != organization_id:
                continue  # defense in depth; RLS is the primary boundary
            verified = parse_domain_identity(row.normalized_domain, private=False)
            if verified.validation is not ValidationStatus.VALID:
                continue
            status = ownership_service.effective_status(row, now=current)
            expired = _is_expired(row, current)
            revoked = getattr(row, "revoked_at", None) is not None
            conflicted = status == CONFLICTED or bool(conflicts.get(row.normalized_domain))

            if conflicted:
                observation = _Observation(
                    _RANK_CONFLICT, CONFLICTED, expired, revoked, True,
                    len(verified.labels), row.normalized_domain,
                )
            elif status == NOT_OWNED:
                observation = _Observation(
                    _RANK_NOT_OWNED, NOT_OWNED, expired, revoked, False,
                    len(verified.labels), row.normalized_domain,
                )
            elif status in PROTECTED_RELATIONSHIPS and not expired and not revoked:
                observation = _Observation(
                    _RANK_PROTECTED, status, False, False, False,
                    len(verified.labels), row.normalized_domain,
                )
            elif status in PROTECTED_RELATIONSHIPS:
                observation = _Observation(
                    _RANK_STALE, UNKNOWN, expired, revoked, False,
                    len(verified.labels), row.normalized_domain,
                )
            else:
                observation = _Observation(
                    _RANK_UNKNOWN, UNKNOWN, expired, revoked, False,
                    len(verified.labels), row.normalized_domain,
                )

            for key, candidate in candidates.items():
                if _covers(verified, candidate, scope=row.scope):
                    observations[key].append(observation)

        decisions: dict[str, OwnershipDecision] = {
            key: OwnershipDecision(canonical_domain=key, relationship=UNKNOWN)
            for key in candidates
        }
        for key, matching in observations.items():
            if not matching:
                continue
            best = max(matching, key=lambda item: (item.rank, item.specificity))
            decisions[key] = OwnershipDecision(
                canonical_domain=key,
                relationship=best.relationship,
                in_scope=best.rank == _RANK_PROTECTED,
                expired=best.expired,
                revoked=best.revoked,
                conflicted=best.conflicted,
                basis_domain=best.basis_domain,
            )

        return OwnershipContext(
            organization_id=organization_id,
            decisions=MappingProxyType(decisions),
            available=True,
            captured_at=current,
        )
    except Exception:
        # Never leak an exception (or a foreign tenant's detail) into a scan.
        return OwnershipContext(
            organization_id=organization_id,
            decisions=MappingProxyType({}),
            available=False,
            unavailable_reason=LOOKUP_FAILED,
            captured_at=current,
        )


def ownership_adjustment(
    decision: OwnershipDecision,
    evidence_state: EvidenceState | str,
) -> OwnershipAdjustment:
    """Decide only what ownership may change about one evidence accusation."""
    state = evidence_state.value if isinstance(evidence_state, Enum) else str(evidence_state).upper()
    known_states = {item.value for item in EvidenceState}
    context_only = state in CONTEXT_ONLY_EVIDENCE_STATES
    self_accusation = state == EvidenceState.UNSUPPORTED_EXTERNAL_SELF_IMPERSONATION.value
    compromise = state == EvidenceState.INDEPENDENT_COMPROMISE.value and not context_only

    protected = (
        decision.relationship in PROTECTED_RELATIONSHIPS
        and decision.in_scope
        and not decision.expired
        and not decision.revoked
        and not decision.conflicted
    )
    suppress = protected and self_accusation and not compromise
    preserve = compromise or decision.conflicted or (
        state not in known_states and not context_only
    )

    if suppress:
        reason = "VERIFIED_SCOPE_SUPPRESSES_UNSUPPORTED_SELF_ACCUSATION"
    elif compromise:
        reason = "INDEPENDENT_COMPROMISE_PRESERVED"
    elif context_only:
        reason = REASON_CONTEXT_ONLY
    elif decision.conflicted:
        reason = "CONFLICT_ABSTAIN"
    elif decision.expired:
        reason = "EXPIRED_OWNERSHIP"
    elif decision.revoked:
        reason = "REVOKED_OWNERSHIP"
    elif not decision.in_scope:
        reason = "OUT_OF_SCOPE"
    elif state == EvidenceState.NONE.value:
        reason = "NO_EVIDENCE"
    else:
        reason = "UNKNOWN_EVIDENCE_STATE"

    return OwnershipAdjustment(
        suppress_self_impersonation=suppress,
        preserve_compromise=preserve,
        abstain_ownership=decision.conflicted,
        evidence_based=not suppress,
        reason_code=reason,
    )


__all__ = [
    "MAX_DOMAINS", "MAX_ROWS", "UNKNOWN", "CONFLICTED", "NOT_OWNED",
    "PROTECTED_RELATIONSHIPS", "LOOKUP_FAILED", "EvidenceState",
    "CONTEXT_ONLY_EVIDENCE_STATES", "REASON_CONTEXT_ONLY",
    "OwnershipDecision", "OwnershipContext", "OwnershipAdjustment",
    "load_ownership_context", "ownership_adjustment",
]
