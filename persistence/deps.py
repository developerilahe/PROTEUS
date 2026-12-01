"""Tenant dependencies for scan and URL-inspection routes."""
from __future__ import annotations

import uuid
from dataclasses import dataclass

from fastapi import Depends, HTTPException, Request
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from auth.deps import AuthContext, get_current_session
from db.deps import get_db_session
from db.models import Organization, OrganizationMembership, Scan, User
from tenancy.context import TenantContext
from tenancy.db_context import set_organization_context, set_user_context


@dataclass(frozen=True)
class ScanContext:
    auth: AuthContext
    db: AsyncSession
    scan: Scan
    organization: Organization
    membership: OrganizationMembership

    @property
    def user(self) -> User:
        return self.auth.user

    @property
    def role(self) -> str:
        return self.membership.role


def _not_found(detail: str = "Scan not found") -> HTTPException:
    return HTTPException(status_code=404, detail=detail)


async def _load_active_tenant(
    db: AsyncSession, *, user_id: uuid.UUID, organization_id: uuid.UUID
) -> tuple[Organization, OrganizationMembership]:
    membership = (
        await db.execute(
            select(OrganizationMembership).where(
                OrganizationMembership.organization_id == organization_id,
                OrganizationMembership.user_id == user_id,
                OrganizationMembership.status == "active",
            )
        )
    ).scalar_one_or_none()
    if membership is None:
        raise _not_found("Organization not found")
    organization = (
        await db.execute(
            select(Organization).where(Organization.id == organization_id)
        )
    ).scalar_one_or_none()
    if organization is None or organization.status != "active":
        raise _not_found("Organization not found")
    return organization, membership


async def get_header_tenant_context(
    request: Request,
    auth: AuthContext = Depends(get_current_session),
    db: AsyncSession = Depends(get_db_session),
) -> TenantContext:
    raw = (request.headers.get("x-organization-id") or "").strip()
    if not raw:
        raise HTTPException(
            status_code=400, detail="X-Organization-Id header is required"
        )
    try:
        organization_id = uuid.UUID(raw)
    except ValueError:
        raise HTTPException(
            status_code=400, detail="X-Organization-Id must be a UUID"
        ) from None

    await set_user_context(db, auth.user.id)
    organization, membership = await _load_active_tenant(
        db, user_id=auth.user.id, organization_id=organization_id
    )
    await set_organization_context(db, organization_id)
    return TenantContext(
        auth=auth,
        db=db,
        organization=organization,
        membership=membership,
    )


async def get_scan_context(
    scan_id: uuid.UUID,
    auth: AuthContext = Depends(get_current_session),
    db: AsyncSession = Depends(get_db_session),
) -> ScanContext:
    return await _load_scan_context(db=db, auth=auth, scan_id=scan_id)


async def get_scan_context_query(
    scan_id: uuid.UUID,
    auth: AuthContext = Depends(get_current_session),
    db: AsyncSession = Depends(get_db_session),
) -> ScanContext:
    """Same authorization, for routes that take scan_id as a query parameter."""
    return await _load_scan_context(db=db, auth=auth, scan_id=scan_id)


async def load_authorized_scan(
    *, db: AsyncSession, auth: AuthContext, scan_id: uuid.UUID
) -> ScanContext:
    """Resolve a scan through the same tenancy/authorization path as scan routes.

    The scan_id is a lookup selector only; provenance comes from persisted state.
    """
    return await _load_scan_context(db=db, auth=auth, scan_id=scan_id)


async def _load_scan_context(
    *, db: AsyncSession, auth: AuthContext, scan_id: uuid.UUID
) -> ScanContext:
    await set_user_context(db, auth.user.id)
    scan = (
        await db.execute(select(Scan).where(Scan.id == scan_id))
    ).scalar_one_or_none()
    if scan is None:
        raise _not_found()
    organization, membership = await _load_active_tenant(
        db, user_id=auth.user.id, organization_id=scan.organization_id
    )
    await set_organization_context(db, scan.organization_id)
    return ScanContext(
        auth=auth,
        db=db,
        scan=scan,
        organization=organization,
        membership=membership,
    )


def require_scan_creator(role: str) -> None:
    if role not in ("owner", "admin", "member"):
        raise HTTPException(
            status_code=403, detail="Your role cannot create scans"
        )
