"""Organization, membership, and organization-invitation routes (CP3)."""
from __future__ import annotations

import logging
import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Response, status
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from auth.deps import (
    get_auth_settings,
    require_csrf,
    require_trusted_origin,
)
from auth.mailer import MailerUnavailable, get_mailer
from core.schemas import (
    MemberRoleUpdateRequest,
    MembershipPublic,
    OrganizationCreateRequest,
    OrganizationInvitationAcceptRequest,
    OrganizationInvitationCreateRequest,
    OrganizationInvitationPublic,
    OrganizationPublic,
    OrganizationUpdateRequest,
    OwnershipTransferRequest,
    OwnershipTransferResponse,
)
from db.models import (
    Organization,
    OrganizationInvitation,
    OrganizationMembership,
    User,
)

from . import authz, rate_limit, service
from .context import TenantContext, UserContext, get_tenant_context, get_user_context
from .service import now_utc

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api", tags=["organizations"])

DEV_ENVIRONMENT = "development"


def _org_public(organization: Organization, role: str) -> OrganizationPublic:
    return OrganizationPublic(
        id=organization.id,
        name=organization.name,
        slug=organization.slug,
        kind=organization.kind,
        status=organization.status,
        owner_user_id=organization.owner_user_id,
        role=role,
        created_at=organization.created_at,
    )


def _membership_public(
    membership: OrganizationMembership, user: User
) -> MembershipPublic:
    return MembershipPublic(
        user_id=membership.user_id,
        email=user.email,
        display_name=user.display_name,
        role=membership.role,
        status=membership.status,
        created_at=membership.created_at,
    )


def _invitation_status(
    invitation: OrganizationInvitation, now: datetime
) -> str:
    if invitation.revoked_at is not None:
        return "revoked"
    if invitation.accepted_at is not None:
        return "accepted"
    if invitation.expires_at <= now:
        return "expired"
    return "pending"


def _invitation_public(
    invitation: OrganizationInvitation,
    *,
    dev_token: str | None = None,
    public_base_url: str | None = None,
) -> OrganizationInvitationPublic:
    now = datetime.now(timezone.utc)
    return OrganizationInvitationPublic(
        id=invitation.id,
        organization_id=invitation.organization_id,
        email=invitation.email,
        role=invitation.role,
        status=_invitation_status(invitation, now),
        invited_by_user_id=invitation.invited_by_user_id,
        created_at=invitation.created_at,
        expires_at=invitation.expires_at,
        accepted_at=invitation.accepted_at,
        revoked_at=invitation.revoked_at,
        dev_invitation_token=dev_token,
        dev_accept_url=(
            f"{public_base_url}/organizations#invite={dev_token}"
            if dev_token and public_base_url
            else None
        ),
    )


def _deliver_invitation(
    settings,
    *,
    email: str,
    organization: Organization,
    raw_token: str,
) -> None:
    link = f"{settings.public_base_url}/organizations#invite={raw_token}"
    body = (
        f"You have been invited to the PROTEUS organization \"{organization.name}\".\n\n"
        f"Sign in with this email address and open:\n{link}\n\n"
        "The invitation expires in 7 days. If you were not expecting this, ignore it."
    )
    try:
        get_mailer(settings).send(
            to=email, subject="PROTEUS organization invitation", body=body
        )
    except MailerUnavailable:
        logger.warning(
            "Organization invitation created but email delivery is not configured"
        )
    except Exception as exc:  # noqa: BLE001 - delivery must not fail the request
        logger.warning(
            "Organization invitation email failed (%s)", type(exc).__name__
        )


@router.post(
    "/organizations",
    response_model=OrganizationPublic,
    status_code=status.HTTP_201_CREATED,
)
async def create_organization(
    payload: OrganizationCreateRequest,
    context: UserContext = Depends(get_user_context),
    _origin: None = Depends(require_trusted_origin),
    _csrf: None = Depends(require_csrf),
) -> OrganizationPublic:
    if len(payload.name.strip()) < 2:
        raise HTTPException(status_code=400, detail="Organization name is too short")
    if not await rate_limit.ORGANIZATION_CREATE.allow(context.db, f"user:{context.user.id}"):
        _rate_limited()
    organization = await service.create_shared_organization(
        context.db,
        creator=context.user,
        name=payload.name,
        slug=payload.slug,
    )
    await context.db.commit()
    return _org_public(organization, authz.OWNER)


@router.get("/organizations", response_model=list[OrganizationPublic])
async def list_organizations(
    context: UserContext = Depends(get_user_context),
) -> list[OrganizationPublic]:
    rows = await service.list_organizations(context.db, context.user.id)
    return [_org_public(organization, role) for organization, role in rows]


@router.get(
    "/organizations/{organization_id}", response_model=OrganizationPublic
)
async def get_organization(
    tenant: TenantContext = Depends(get_tenant_context),
) -> OrganizationPublic:
    return _org_public(tenant.organization, tenant.role)


@router.patch(
    "/organizations/{organization_id}", response_model=OrganizationPublic
)
async def update_organization(
    payload: OrganizationUpdateRequest,
    tenant: TenantContext = Depends(get_tenant_context),
    _origin: None = Depends(require_trusted_origin),
    _csrf: None = Depends(require_csrf),
) -> OrganizationPublic:
    authz.require_admin(tenant)
    fields = payload.model_dump(exclude_unset=True)
    if not fields:
        raise HTTPException(status_code=400, detail="No fields to update")

    organization = await service.lock_organization(tenant.db, tenant.organization.id)
    if "name" in fields:
        if len(fields["name"].strip()) < 2:
            raise HTTPException(
                status_code=400, detail="Organization name is too short"
            )
        organization.name = fields["name"].strip()
    if "slug" in fields:
        organization.slug = fields["slug"]
    organization.updated_at = now_utc()
    try:
        await tenant.db.commit()
    except IntegrityError:
        await tenant.db.rollback()
        raise HTTPException(
            status_code=409, detail="Organization slug is already in use"
        ) from None
    return _org_public(organization, tenant.role)


@router.get(
    "/organizations/{organization_id}/members",
    response_model=list[MembershipPublic],
)
async def list_members(
    tenant: TenantContext = Depends(get_tenant_context),
) -> list[MembershipPublic]:
    rows = await service.list_members(tenant.db, tenant.organization.id)
    return [_membership_public(membership, user) for membership, user in rows]


@router.patch(
    "/organizations/{organization_id}/members/{user_id}",
    response_model=MembershipPublic,
)
async def update_member(
    user_id: uuid.UUID,
    payload: MemberRoleUpdateRequest,
    tenant: TenantContext = Depends(get_tenant_context),
    _origin: None = Depends(require_trusted_origin),
    _csrf: None = Depends(require_csrf),
) -> MembershipPublic:
    authz.require_admin(tenant)
    authz.require_shared_organization(tenant)
    await service.lock_organization(tenant.db, tenant.organization.id)

    target = await service.get_active_membership(
        tenant.db, organization_id=tenant.organization.id, user_id=user_id
    )
    if not authz.can_change_role(
        tenant.role, tenant.user.id, user_id, target.role, payload.role
    ):
        raise HTTPException(
            status_code=403, detail="You cannot change that member's role"
        )

    membership = await service.update_member_role(
        tenant.db,
        organization_id=tenant.organization.id,
        target_user_id=user_id,
        new_role=payload.role,
    )
    await tenant.db.commit()
    user = (
        await tenant.db.execute(select(User).where(User.id == user_id))
    ).scalar_one()
    return _membership_public(membership, user)


@router.delete(
    "/organizations/{organization_id}/members/{user_id}",
    status_code=status.HTTP_204_NO_CONTENT,
)
async def remove_member(
    user_id: uuid.UUID,
    tenant: TenantContext = Depends(get_tenant_context),
    _origin: None = Depends(require_trusted_origin),
    _csrf: None = Depends(require_csrf),
) -> Response:
    authz.require_admin(tenant)
    authz.require_shared_organization(tenant)
    await service.lock_organization(tenant.db, tenant.organization.id)

    target = await service.get_active_membership(
        tenant.db, organization_id=tenant.organization.id, user_id=user_id
    )
    if not authz.can_remove(tenant.role, tenant.user.id, user_id, target.role):
        raise HTTPException(
            status_code=403, detail="You cannot remove that member"
        )

    await service.remove_member(
        tenant.db, organization_id=tenant.organization.id, target_user_id=user_id
    )
    await tenant.db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post(
    "/organizations/{organization_id}/invitations",
    response_model=OrganizationInvitationPublic,
    status_code=status.HTTP_201_CREATED,
)
async def create_invitation(
    payload: OrganizationInvitationCreateRequest,
    tenant: TenantContext = Depends(get_tenant_context),
    settings=Depends(get_auth_settings),
    _origin: None = Depends(require_trusted_origin),
    _csrf: None = Depends(require_csrf),
) -> OrganizationInvitationPublic:
    authz.require_admin(tenant)
    authz.require_shared_organization(tenant)
    if not authz.can_invite(tenant.role, payload.role):
        raise HTTPException(
            status_code=403, detail="You cannot invite that role"
        )
    if not await rate_limit.INVITATION_CREATE.allow(tenant.db, f"user:{tenant.user.id}"):
        _rate_limited()

    await service.lock_organization(tenant.db, tenant.organization.id)
    try:
        invitation, raw_token = await service.create_invitation(
            tenant.db,
            organization=tenant.organization,
            inviter=tenant.user,
            email=payload.email,
            role=payload.role,
        )
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid email address") from None
    await tenant.db.commit()

    _deliver_invitation(
        settings,
        email=invitation.email,
        organization=tenant.organization,
        raw_token=raw_token,
    )
    dev_token = (
        raw_token if settings.environment == DEV_ENVIRONMENT else None
    )
    return _invitation_public(
        invitation,
        dev_token=dev_token,
        public_base_url=settings.public_base_url,
    )


@router.get(
    "/organizations/{organization_id}/invitations",
    response_model=list[OrganizationInvitationPublic],
)
async def list_invitations(
    tenant: TenantContext = Depends(get_tenant_context),
) -> list[OrganizationInvitationPublic]:
    authz.require_admin(tenant)
    rows = (
        await tenant.db.execute(
            select(OrganizationInvitation)
            .where(
                OrganizationInvitation.organization_id == tenant.organization.id
            )
            .order_by(OrganizationInvitation.created_at.desc())
        )
    ).scalars().all()
    return [_invitation_public(invitation) for invitation in rows]


@router.delete(
    "/organizations/{organization_id}/invitations/{invitation_id}",
    status_code=status.HTTP_204_NO_CONTENT,
)
async def revoke_invitation(
    invitation_id: uuid.UUID,
    tenant: TenantContext = Depends(get_tenant_context),
    _origin: None = Depends(require_trusted_origin),
    _csrf: None = Depends(require_csrf),
) -> Response:
    authz.require_admin(tenant)
    authz.require_shared_organization(tenant)
    await service.lock_organization(tenant.db, tenant.organization.id)

    existing = await service.get_invitation(
        tenant.db,
        organization_id=tenant.organization.id,
        invitation_id=invitation_id,
    )
    if not authz.can_revoke(tenant.role, existing.role):
        raise HTTPException(
            status_code=403, detail="You cannot revoke that invitation"
        )
    await service.revoke_invitation(
        tenant.db,
        organization_id=tenant.organization.id,
        invitation_id=invitation_id,
    )
    await tenant.db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post(
    "/organizations/{organization_id}/transfer-ownership",
    response_model=OwnershipTransferResponse,
)
async def transfer_ownership(
    payload: OwnershipTransferRequest,
    tenant: TenantContext = Depends(get_tenant_context),
    _origin: None = Depends(require_trusted_origin),
    _csrf: None = Depends(require_csrf),
) -> OwnershipTransferResponse:
    authz.require_owner(tenant)
    actor_membership, target_membership = await service.transfer_ownership(
        tenant.db,
        organization_id=tenant.organization.id,
        actor_user_id=tenant.user.id,
        target_user_id=payload.user_id,
    )
    await tenant.db.commit()

    users = {
        user.id: user
        for user in (
            await tenant.db.execute(
                select(User).where(
                    User.id.in_([tenant.user.id, payload.user_id])
                )
            )
        ).scalars()
    }
    organization = tenant.organization
    return OwnershipTransferResponse(
        organization=_org_public(organization, "admin"),
        previous_owner=_membership_public(
            actor_membership, users[tenant.user.id]
        ),
        new_owner=_membership_public(
            target_membership, users[payload.user_id]
        ),
    )


@router.post(
    "/organizations/{organization_id}/deactivate",
    response_model=OrganizationPublic,
)
async def deactivate_organization(
    tenant: TenantContext = Depends(get_tenant_context),
    _origin: None = Depends(require_trusted_origin),
    _csrf: None = Depends(require_csrf),
) -> OrganizationPublic:
    authz.require_owner(tenant)
    organization = await service.deactivate_organization(
        tenant.db, organization_id=tenant.organization.id
    )
    await tenant.db.commit()
    return _org_public(organization, tenant.role)


@router.post(
    "/organization-invitations/accept",
    response_model=OrganizationPublic,
)
async def accept_organization_invitation(
    payload: OrganizationInvitationAcceptRequest,
    context: UserContext = Depends(get_user_context),
    _origin: None = Depends(require_trusted_origin),
    _csrf: None = Depends(require_csrf),
) -> OrganizationPublic:
    if not await rate_limit.INVITATION_ACCEPT.allow(context.db, f"user:{context.user.id}"):
        _rate_limited()
    organization, membership = await service.accept_invitation(
        context.db, user=context.user, raw_token=payload.token
    )
    await context.db.commit()
    return _org_public(organization, membership.role)


def _rate_limited() -> None:
    raise HTTPException(
        status_code=429, detail="Too many attempts. Please wait and try again."
    )
