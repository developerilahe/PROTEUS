"""Tenant-scoped domain ownership API (CP9.2G Phase B)."""
from __future__ import annotations

import logging
import uuid

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import select

from auth.deps import require_csrf, require_trusted_origin
from db.models import DomainVerificationAudit, OrganizationDomain
from tenancy import authz
from tenancy.context import TenantContext, get_tenant_context

from . import rate_limit, service
from .dns import TxtResolver, get_txt_resolver
from .schemas import (
    AuditPublic,
    DomainCreateRequest,
    DomainPublic,
    VerifyRequest,
    VerificationChallengePublic,
    VerifyResult,
)

router = APIRouter(prefix="/api", tags=["domains"])
logger = logging.getLogger(__name__)


def _not_found() -> HTTPException:
    return HTTPException(status_code=404, detail="Domain not found")


def _rate_limited() -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_429_TOO_MANY_REQUESTS,
        detail="Rate limit exceeded",
    )


async def require_verification_key(request: Request) -> None:
    """Fail closed without exposing configuration details to clients."""
    if service.key_issue() is not None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Domain verification is temporarily unavailable",
        )


def _public(record: OrganizationDomain, *, conflicted: bool = False) -> DomainPublic:
    status_value = service.effective_status(record)
    if conflicted and status_value in {"VERIFIED_OWNED", "VERIFIED_AUTHORIZED"}:
        status_value = "CONFLICTED"
    return DomainPublic(
        id=record.id,
        organization_id=record.organization_id,
        domain=record.display_domain,
        normalized_domain=record.normalized_domain,
        scope=record.scope,
        verification_status=status_value,
        verification_method=record.verification_method,
        verified_at=record.verified_at,
        verification_expires_at=record.verification_expires_at,
        last_checked_at=record.last_checked_at,
        created_at=record.created_at,
        revoked_at=record.revoked_at,
    )


@router.get(
    "/organizations/{organization_id}/domains",
    response_model=list[DomainPublic],
)
async def list_domains(
    tenant: TenantContext = Depends(get_tenant_context),
) -> list[DomainPublic]:
    rows = await tenant.db.execute(
        select(OrganizationDomain)
        .where(OrganizationDomain.organization_id == tenant.organization.id)
        .order_by(OrganizationDomain.created_at.desc())
    )
    result = []
    for row in rows.scalars():
        conflicted = await service.conflict_exists(
            tenant.db, normalized_domain=row.normalized_domain,
            org_id=tenant.organization.id,
        )
        result.append(_public(row, conflicted=conflicted))
    return result


@router.post(
    "/organizations/{organization_id}/domains",
    response_model=DomainPublic,
    status_code=status.HTTP_201_CREATED,
)
async def create_domain(
    payload: DomainCreateRequest,
    tenant: TenantContext = Depends(get_tenant_context),
    _origin: None = Depends(require_trusted_origin),
    _csrf: None = Depends(require_csrf),
) -> DomainPublic:
    authz.require_admin(tenant)
    if not await rate_limit.DOMAIN_CREATE.allow(
        tenant.db, f"user:{tenant.user.id}"
    ):
        raise _rate_limited()
    try:
        record = await service.add_domain(
            tenant.db, org_id=tenant.organization.id, raw=payload.domain,
            actor=tenant.user.id,
        )
        await tenant.db.commit()
    except ValueError as exc:
        await tenant.db.rollback()
        reason = str(exc)
        if reason == "DOMAIN_EXISTS":
            raise HTTPException(status_code=409, detail=reason) from None
        raise HTTPException(status_code=400, detail=reason) from None
    return _public(record)


@router.get(
    "/organizations/{organization_id}/domains/{domain_id}",
    response_model=DomainPublic,
)
async def get_domain(
    domain_id: uuid.UUID,
    tenant: TenantContext = Depends(get_tenant_context),
) -> DomainPublic:
    record = await tenant.db.get(OrganizationDomain, domain_id)
    if record is None or record.organization_id != tenant.organization.id:
        raise _not_found()
    conflicted = await service.conflict_exists(
        tenant.db, normalized_domain=record.normalized_domain,
        org_id=tenant.organization.id,
    )
    return _public(record, conflicted=conflicted)


@router.post(
    "/organizations/{organization_id}/domains/{domain_id}/verification-challenges",
    response_model=VerificationChallengePublic,
    status_code=status.HTTP_201_CREATED,
)
async def create_challenge(
    domain_id: uuid.UUID,
    tenant: TenantContext = Depends(get_tenant_context),
    _key: None = Depends(require_verification_key),
    _origin: None = Depends(require_trusted_origin),
    _csrf: None = Depends(require_csrf),
) -> VerificationChallengePublic:
    authz.require_admin(tenant)
    if not await rate_limit.CHALLENGE_CREATE.allow(
        tenant.db, f"user:{tenant.user.id}"
    ):
        raise _rate_limited()
    try:
        result = await service.issue_challenge(
            tenant.db, org_id=tenant.organization.id, domain_id=domain_id,
            actor=tenant.user.id,
        )
        await tenant.db.commit()
    except LookupError:
        await tenant.db.rollback()
        raise _not_found() from None
    except ValueError as exc:
        await tenant.db.rollback()
        raise HTTPException(status_code=409, detail=str(exc)) from None
    return VerificationChallengePublic(**result)


@router.post(
    "/organizations/{organization_id}/domains/{domain_id}/verification-challenges/rotate",
    response_model=VerificationChallengePublic,
    status_code=status.HTTP_201_CREATED,
)
async def rotate_challenge(
    domain_id: uuid.UUID,
    tenant: TenantContext = Depends(get_tenant_context),
    _key: None = Depends(require_verification_key),
    _origin: None = Depends(require_trusted_origin),
    _csrf: None = Depends(require_csrf),
) -> VerificationChallengePublic:
    authz.require_admin(tenant)
    if not await rate_limit.CHALLENGE_CREATE.allow(
        tenant.db, f"user:{tenant.user.id}"
    ):
        raise _rate_limited()
    try:
        result = await service.rotate_challenge(
            tenant.db, org_id=tenant.organization.id, domain_id=domain_id,
            actor=tenant.user.id,
        )
        await tenant.db.commit()
    except LookupError:
        await tenant.db.rollback()
        raise _not_found() from None
    except ValueError as exc:
        await tenant.db.rollback()
        raise HTTPException(status_code=409, detail=str(exc)) from None
    return VerificationChallengePublic(**result)


@router.post(
    "/organizations/{organization_id}/domains/{domain_id}/verify",
    response_model=VerifyResult,
)
async def verify_domain(
    domain_id: uuid.UUID,
    payload: VerifyRequest,
    tenant: TenantContext = Depends(get_tenant_context),
    resolver: TxtResolver = Depends(get_txt_resolver),
    _key: None = Depends(require_verification_key),
    _origin: None = Depends(require_trusted_origin),
    _csrf: None = Depends(require_csrf),
) -> VerifyResult:
    authz.require_admin(tenant)
    if not await rate_limit.VERIFY_ATTEMPT.allow(
        tenant.db, f"user:{tenant.user.id}"
    ):
        raise _rate_limited()
    try:
        result = await service.verify(
            tenant.db, org_id=tenant.organization.id, domain_id=domain_id,
            challenge_id=payload.challenge_id, resolver=resolver,
            actor=tenant.user.id,
        )
    except LookupError:
        await tenant.db.rollback()
        raise _not_found() from None
    return VerifyResult(**result)


@router.post(
    "/organizations/{organization_id}/domains/{domain_id}/revoke",
    response_model=DomainPublic,
)
async def revoke_domain(
    domain_id: uuid.UUID,
    tenant: TenantContext = Depends(get_tenant_context),
    _origin: None = Depends(require_trusted_origin),
    _csrf: None = Depends(require_csrf),
) -> DomainPublic:
    authz.require_admin(tenant)
    if not await rate_limit.DOMAIN_MUTATE.allow(
        tenant.db, f"user:{tenant.user.id}"
    ):
        raise _rate_limited()
    record = await service.revoke(
        tenant.db, org_id=tenant.organization.id, domain_id=domain_id,
        actor=tenant.user.id,
    )
    if record is None:
        raise _not_found()
    await tenant.db.commit()
    return _public(record)


@router.get(
    "/organizations/{organization_id}/domains/{domain_id}/verification-history",
    response_model=list[AuditPublic],
)
async def verification_history(
    domain_id: uuid.UUID,
    tenant: TenantContext = Depends(get_tenant_context),
) -> list[AuditPublic]:
    record = await tenant.db.get(OrganizationDomain, domain_id)
    if record is None or record.organization_id != tenant.organization.id:
        raise _not_found()
    rows = await tenant.db.execute(
        select(DomainVerificationAudit)
        .where(
            DomainVerificationAudit.organization_id == tenant.organization.id,
            DomainVerificationAudit.organization_domain_id == domain_id,
        )
        .order_by(DomainVerificationAudit.created_at.desc())
        .limit(100)
    )
    return [
        AuditPublic(
            id=row.id, action=row.action, outcome=row.outcome,
            reason_code=row.reason_code, detail=row.detail,
            created_at=row.created_at,
        )
        for row in rows.scalars()
    ]
