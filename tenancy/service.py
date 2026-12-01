"""Organization, membership, and invitation services."""
from __future__ import annotations

import re
import secrets
import uuid
from datetime import datetime, timedelta, timezone

from fastapi import HTTPException
from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from auth.tokens import generate_token, hash_token, normalize_email
from core.ai_quota_config import QuotaSettings
from db.models import (
    AiPlanTemplate,
    Organization,
    OrganizationAiQuota,
    OrganizationInvitation,
    OrganizationMembership,
    User,
)

from .db_context import set_organization_context, set_user_context

INVITATION_TTL = timedelta(days=7)

_SLUG_RE = re.compile(r"[^a-z0-9]+")


def now_utc() -> datetime:
    return datetime.now(timezone.utc)


def personal_workspace_name(user: User) -> str:
    label = (user.display_name or user.email.split("@", 1)[0]).strip() or "Personal"
    return f"{label[:105]}'s workspace"


def personal_workspace_slug(user: User) -> str:
    # Derived from the unique user id, so no collision retry loop is needed.
    return f"personal-{user.id.hex[:16]}"


def generate_slug(name: str) -> str:
    base = _SLUG_RE.sub("-", name.lower()).strip("-")[:30].strip("-") or "org"
    return f"{base}-{secrets.token_hex(2)}"


DEFAULT_FREE_QUOTA = {
    "plan_code": "free",
    "daily_requests": 100,
    "monthly_requests": 1000,
    "user_daily_requests": 25,
    "monthly_tokens": 2_000_000,
    "monthly_cost_micros": 10_000_000,
}


async def _initialize_org_quota(db: AsyncSession, organization_id: uuid.UUID) -> None:
    """CP5.1 §7.1.1: atomic default quota row in the same org-creation tx.

    Caller must have set org context and flushed an active owner/admin membership
    so the RLS INSERT policy authorizes the row. Idempotent by organization_id PK.
    """
    template = await db.get(AiPlanTemplate, "free")
    values = dict(DEFAULT_FREE_QUOTA)
    if template is not None:
        if not template.enabled or not isinstance(template.limits, dict):
            raise ValueError("Invalid free quota template")
        for key in DEFAULT_FREE_QUOTA.keys() - {"plan_code"}:
            value = template.limits.get(key)
            maximum = 2147483647 if key.endswith("requests") else 9223372036854775807
            if not isinstance(value, int) or isinstance(value, bool) or not 0 <= value <= maximum:
                raise ValueError("Invalid free quota template")
            values[key] = value
    quota = OrganizationAiQuota(organization_id=organization_id, **values)
    if not QuotaSettings.from_env().permits(quota):
        raise ValueError("Quota template exceeds configured hard maxima")
    db.add(quota)
    await db.flush()


async def create_personal_workspace(db: AsyncSession, user: User) -> Organization:
    """Must run in the same transaction that creates the user."""
    await set_user_context(db, user.id)
    organization_id = uuid.uuid4()
    # Set context before inserting: PostgreSQL applies the SELECT policy to
    # INSERT ... RETURNING rows, and no membership exists yet.
    await set_organization_context(db, organization_id)
    organization = Organization(
        id=organization_id,
        name=personal_workspace_name(user),
        slug=personal_workspace_slug(user),
        kind="personal",
        status="active",
        owner_user_id=user.id,
        created_by_user_id=user.id,
    )
    db.add(organization)
    await db.flush()

    await set_organization_context(db, organization.id)
    db.add(
        OrganizationMembership(
            organization_id=organization.id,
            user_id=user.id,
            role="owner",
            status="active",
        )
    )
    await db.flush()
    await _initialize_org_quota(db, organization.id)
    await set_organization_context(db, None)
    return organization


async def create_shared_organization(
    db: AsyncSession, *, creator: User, name: str, slug: str | None
) -> Organization:
    organization_id = uuid.uuid4()
    await set_organization_context(db, organization_id)
    organization = Organization(
        id=organization_id,
        name=name.strip(),
        slug=slug or generate_slug(name),
        kind="shared",
        status="active",
        owner_user_id=None,
        created_by_user_id=creator.id,
    )
    db.add(organization)
    try:
        await db.flush()
    except IntegrityError:
        raise HTTPException(
            status_code=409, detail="Organization slug is already in use"
        ) from None

    await set_organization_context(db, organization.id)
    db.add(
        OrganizationMembership(
            organization_id=organization.id,
            user_id=creator.id,
            role="owner",
            status="active",
        )
    )
    await db.flush()
    await _initialize_org_quota(db, organization.id)
    return organization


async def list_organizations(
    db: AsyncSession, user_id: uuid.UUID
) -> list[tuple[Organization, str]]:
    rows = (
        await db.execute(
            select(Organization, OrganizationMembership.role)
            .join(
                OrganizationMembership,
                OrganizationMembership.organization_id == Organization.id,
            )
            .where(
                OrganizationMembership.user_id == user_id,
                OrganizationMembership.status == "active",
                Organization.status == "active",
            )
            .order_by(
                (Organization.kind == "personal").desc(),
                Organization.name.asc(),
            )
        )
    ).all()
    return [(row[0], row[1]) for row in rows]


async def list_members(
    db: AsyncSession, organization_id: uuid.UUID
) -> list[tuple[OrganizationMembership, User]]:
    rows = (
        await db.execute(
            select(OrganizationMembership, User)
            .join(User, User.id == OrganizationMembership.user_id)
            .where(OrganizationMembership.organization_id == organization_id)
            .order_by(OrganizationMembership.role.asc(), User.email.asc())
        )
    ).all()
    return [(row[0], row[1]) for row in rows]


async def create_invitation(
    db: AsyncSession,
    *,
    organization: Organization,
    inviter: User,
    email: str,
    role: str,
) -> tuple[OrganizationInvitation, str]:
    normalized = normalize_email(email)
    existing = (
        await db.execute(
            select(OrganizationMembership).where(
                OrganizationMembership.organization_id == organization.id,
                OrganizationMembership.user_id
                == select(User.id).where(User.email_normalized == normalized).scalar_subquery(),
            )
        )
    ).scalar_one_or_none()
    if existing is not None and existing.status == "active":
        raise HTTPException(
            status_code=409, detail="That user is already a member"
        )

    raw_token = generate_token()
    invitation = OrganizationInvitation(
        organization_id=organization.id,
        email=normalized,
        email_normalized=normalized,
        role=role,
        token_hash=hash_token(raw_token),
        invited_by_user_id=inviter.id,
        expires_at=now_utc() + INVITATION_TTL,
    )
    db.add(invitation)
    try:
        await db.flush()
    except IntegrityError:
        raise HTTPException(
            status_code=409,
            detail="An active invitation already exists for that email",
        ) from None
    return invitation, raw_token


async def get_invitation(
    db: AsyncSession, *, organization_id: uuid.UUID, invitation_id: uuid.UUID
) -> OrganizationInvitation:
    invitation = (
        await db.execute(
            select(OrganizationInvitation).where(
                OrganizationInvitation.id == invitation_id,
                OrganizationInvitation.organization_id == organization_id,
            )
        )
    ).scalar_one_or_none()
    if invitation is None:
        raise HTTPException(status_code=404, detail="Invitation not found")
    return invitation


async def revoke_invitation(
    db: AsyncSession, *, organization_id: uuid.UUID, invitation_id: uuid.UUID
) -> OrganizationInvitation:
    invitation = (
        await db.execute(
            select(OrganizationInvitation)
            .where(
                OrganizationInvitation.id == invitation_id,
                OrganizationInvitation.organization_id == organization_id,
            )
            .with_for_update()
        )
    ).scalar_one_or_none()
    if invitation is None:
        raise HTTPException(status_code=404, detail="Invitation not found")
    if invitation.accepted_at is not None:
        raise HTTPException(status_code=409, detail="Invitation was already accepted")
    if invitation.revoked_at is None:
        invitation.revoked_at = now_utc()
        await db.flush()
    return invitation


async def accept_invitation(
    db: AsyncSession, *, user: User, raw_token: str
) -> tuple[Organization, OrganizationMembership]:
    invitation = (
        await db.execute(
            select(OrganizationInvitation).where(
                OrganizationInvitation.token_hash == hash_token(raw_token),
                OrganizationInvitation.accepted_at.is_(None),
                OrganizationInvitation.revoked_at.is_(None),
            )
        )
    ).scalar_one_or_none()
    if invitation is None:
        raise HTTPException(
            status_code=400, detail="Invitation is invalid or expired"
        )
    # RLS already restricts the lookup to the caller's email; keep the explicit
    # check so the rule is enforced even if a policy changes.
    if invitation.email_normalized != user.email_normalized:
        raise HTTPException(
            status_code=400, detail="Invitation is invalid or expired"
        )
    if invitation.expires_at <= now_utc():
        raise HTTPException(
            status_code=400, detail="Invitation is invalid or expired"
        )

    # Possession of a valid, email-bound, single-use invitation is what
    # authorizes this one organization context. The id comes from the database.
    await set_organization_context(db, invitation.organization_id)

    organization = (
        await db.execute(
            select(Organization).where(Organization.id == invitation.organization_id)
        )
    ).scalar_one_or_none()
    if organization is None or organization.status != "active":
        raise HTTPException(
            status_code=400, detail="Invitation is invalid or expired"
        )

    accepted = await db.execute(
        update(OrganizationInvitation)
        .where(
            OrganizationInvitation.id == invitation.id,
            OrganizationInvitation.accepted_at.is_(None),
            OrganizationInvitation.revoked_at.is_(None),
        )
        .values(accepted_at=now_utc(), accepted_by_user_id=user.id)
    )
    if accepted.rowcount != 1:
        raise HTTPException(
            status_code=400, detail="Invitation is invalid or expired"
        )

    membership = (
        await db.execute(
            select(OrganizationMembership)
            .where(
                OrganizationMembership.organization_id == organization.id,
                OrganizationMembership.user_id == user.id,
            )
            .with_for_update()
        )
    ).scalar_one_or_none()
    if membership is None:
        membership = OrganizationMembership(
            organization_id=organization.id,
            user_id=user.id,
            role=invitation.role,
            status="active",
        )
        db.add(membership)
        try:
            await db.flush()
        except IntegrityError:
            raise HTTPException(
                status_code=409, detail="Membership already exists"
            ) from None
    else:
        raise HTTPException(
            status_code=409, detail="Membership already exists"
        )

    return organization, membership


async def lock_organization(
    db: AsyncSession, organization_id: uuid.UUID
) -> Organization:
    organization = (
        await db.execute(
            select(Organization)
            .where(Organization.id == organization_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
    ).scalar_one_or_none()
    if organization is None or organization.status != "active":
        raise HTTPException(status_code=404, detail="Organization not found")
    return organization


async def get_active_membership(
    db: AsyncSession,
    *,
    organization_id: uuid.UUID,
    user_id: uuid.UUID,
) -> OrganizationMembership:
    membership = (
        await db.execute(
            select(OrganizationMembership).where(
                OrganizationMembership.organization_id == organization_id,
                OrganizationMembership.user_id == user_id,
            )
        )
    ).scalar_one_or_none()
    if membership is None or membership.status != "active":
        raise HTTPException(status_code=404, detail="Member not found")
    return membership


async def get_membership_for_update(
    db: AsyncSession,
    *,
    organization_id: uuid.UUID,
    user_id: uuid.UUID,
) -> OrganizationMembership:
    membership = (
        await db.execute(
            select(OrganizationMembership)
            .where(
                OrganizationMembership.organization_id == organization_id,
                OrganizationMembership.user_id == user_id,
            )
            .with_for_update()
            .execution_options(populate_existing=True)
        )
    ).scalar_one_or_none()
    if membership is None or membership.status != "active":
        raise HTTPException(status_code=404, detail="Member not found")
    return membership


async def update_member_role(
    db: AsyncSession,
    *,
    organization_id: uuid.UUID,
    target_user_id: uuid.UUID,
    new_role: str,
) -> OrganizationMembership:
    membership = await get_membership_for_update(
        db, organization_id=organization_id, user_id=target_user_id
    )
    membership.role = new_role
    membership.updated_at = now_utc()
    try:
        await db.flush()
    except IntegrityError:
        raise HTTPException(
            status_code=409, detail="Role change conflicts with the current owner"
        ) from None
    return membership


async def remove_member(
    db: AsyncSession, *, organization_id: uuid.UUID, target_user_id: uuid.UUID
) -> None:
    membership = await get_membership_for_update(
        db, organization_id=organization_id, user_id=target_user_id
    )
    if membership.role == "owner":
        raise HTTPException(
            status_code=409,
            detail="Transfer ownership before removing the owner",
        )
    await db.delete(membership)
    await db.flush()


async def transfer_ownership(
    db: AsyncSession,
    *,
    organization_id: uuid.UUID,
    actor_user_id: uuid.UUID,
    target_user_id: uuid.UUID,
) -> tuple[OrganizationMembership, OrganizationMembership]:
    organization = (
        await db.execute(
            select(Organization)
            .where(Organization.id == organization_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
    ).scalar_one_or_none()
    if organization is None or organization.status != "active":
        raise HTTPException(status_code=404, detail="Organization not found")
    if organization.kind != "shared":
        raise HTTPException(
            status_code=403, detail="Personal workspaces cannot transfer ownership"
        )

    actor = await get_membership_for_update(
        db, organization_id=organization_id, user_id=actor_user_id
    )
    if actor.role != "owner":
        raise HTTPException(status_code=403, detail="Owner permission required")
    if target_user_id == actor_user_id:
        raise HTTPException(status_code=409, detail="You already own this organization")

    target = await get_membership_for_update(
        db, organization_id=organization_id, user_id=target_user_id
    )
    actor.role = "admin"
    actor.updated_at = now_utc()
    await db.flush()
    target.role = "owner"
    target.updated_at = now_utc()
    await db.flush()
    return actor, target


async def deactivate_organization(
    db: AsyncSession, *, organization_id: uuid.UUID
) -> Organization:
    organization = (
        await db.execute(
            select(Organization)
            .where(Organization.id == organization_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
    ).scalar_one_or_none()
    if organization is None or organization.status != "active":
        raise HTTPException(status_code=404, detail="Organization not found")
    if organization.kind != "shared":
        raise HTTPException(
            status_code=403, detail="Personal workspaces cannot be deactivated"
        )
    organization.status = "inactive"
    organization.updated_at = now_utc()
    await db.execute(
        update(OrganizationInvitation)
        .where(
            OrganizationInvitation.organization_id == organization_id,
            OrganizationInvitation.accepted_at.is_(None),
            OrganizationInvitation.revoked_at.is_(None),
        )
        .values(revoked_at=now_utc())
    )
    await db.flush()
    return organization
