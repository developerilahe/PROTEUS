"""Explicit organization role policy.

The matrix is intentionally small and centralized. Routes call these helpers so
role rules are not re-implemented per endpoint and cannot drift.
"""
from __future__ import annotations

import uuid

from fastapi import HTTPException

from .context import TenantContext

OWNER = "owner"
ADMIN = "admin"
MEMBER = "member"
VIEWER = "viewer"

ROLES = (OWNER, ADMIN, MEMBER, VIEWER)
MANAGEABLE_ROLES = (ADMIN, MEMBER, VIEWER)


def require_admin(context: TenantContext) -> None:
    if context.role not in (OWNER, ADMIN):
        raise HTTPException(
            status_code=403, detail="Administrator permission required"
        )


def require_owner(context: TenantContext) -> None:
    if context.role != OWNER:
        raise HTTPException(status_code=403, detail="Owner permission required")


def require_shared_organization(context: TenantContext) -> None:
    if context.organization.kind != "shared":
        raise HTTPException(
            status_code=403,
            detail="Personal workspaces cannot manage memberships",
        )


def can_invite(actor_role: str, invited_role: str) -> bool:
    if invited_role not in MANAGEABLE_ROLES:
        return False
    if actor_role == OWNER:
        return True
    if actor_role == ADMIN:
        return invited_role in (MEMBER, VIEWER)
    return False


def assignable_roles(actor_role: str) -> tuple[str, ...]:
    if actor_role == OWNER:
        return MANAGEABLE_ROLES
    if actor_role == ADMIN:
        return (MEMBER, VIEWER)
    return ()


def can_revoke(actor_role: str, invitation_role: str) -> bool:
    if actor_role == OWNER:
        return True
    if actor_role == ADMIN:
        return invitation_role in (MEMBER, VIEWER)
    return False


def can_change_role(
    actor_role: str,
    actor_user_id: uuid.UUID,
    target_user_id: uuid.UUID,
    target_role: str,
    new_role: str,
) -> bool:
    if new_role not in MANAGEABLE_ROLES:
        return False
    if target_user_id == actor_user_id:
        return False
    if actor_role == OWNER:
        return target_role != OWNER
    if actor_role == ADMIN:
        return target_role in (MEMBER, VIEWER) and new_role in (MEMBER, VIEWER)
    return False


def can_remove(
    actor_role: str,
    actor_user_id: uuid.UUID,
    target_user_id: uuid.UUID,
    target_role: str,
) -> bool:
    if target_user_id == actor_user_id:
        return False
    if actor_role == OWNER:
        return target_role != OWNER
    if actor_role == ADMIN:
        return target_role in (MEMBER, VIEWER)
    return False
