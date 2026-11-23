"""Tenant-scoped FastAPI dependencies.

Ordering matters: the authenticated user context is established first, the
membership is validated with that context, and only then is the organization
context set transaction-locally. No tenant-scoped query runs before the
membership check.
"""
from __future__ import annotations

import uuid
from dataclasses import dataclass

from fastapi import Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from auth.deps import AuthContext, get_current_session
from db.deps import get_db_session
from db.models import Organization, OrganizationMembership, User

from .db_context import set_organization_context, set_user_context


@dataclass(frozen=True)
class UserContext:
    auth: AuthContext
    db: AsyncSession

    @property
    def user(self) -> User:
        return self.auth.user


@dataclass(frozen=True)
class TenantContext:
    auth: AuthContext
    db: AsyncSession
    organization: Organization
    membership: OrganizationMembership

    @property
    def user(self) -> User:
        return self.auth.user

    @property
    def role(self) -> str:
        return self.membership.role


def _not_found() -> HTTPException:
    # Uniform for unknown organizations and non-members: never disclose tenancy.
    return HTTPException(status_code=404, detail="Organization not found")


async def get_user_context(
    auth: AuthContext = Depends(get_current_session),
    db: AsyncSession = Depends(get_db_session),
) -> UserContext:
    await set_user_context(db, auth.user.id)
    return UserContext(auth=auth, db=db)


async def get_tenant_context(
    organization_id: uuid.UUID,
    context: UserContext = Depends(get_user_context),
) -> TenantContext:
    db = context.db
    membership = (
        await db.execute(
            select(OrganizationMembership).where(
                OrganizationMembership.organization_id == organization_id,
                OrganizationMembership.user_id == context.user.id,
            )
        )
    ).scalar_one_or_none()
    if membership is None or membership.status != "active":
        raise _not_found()

    organization = (
        await db.execute(
            select(Organization).where(Organization.id == organization_id)
        )
    ).scalar_one_or_none()
    if organization is None or organization.status != "active":
        raise _not_found()

    await set_organization_context(db, organization_id)
    return TenantContext(
        auth=context.auth,
        db=db,
        organization=organization,
        membership=membership,
    )
