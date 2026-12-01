"""Authenticated report, integration and delivery controls."""
import uuid

from fastapi import APIRouter, Depends, HTTPException, Response
from pydantic import BaseModel, ConfigDict, Field, SecretStr

from auth.deps import require_csrf, require_trusted_origin
from core.integrations.protocol import DeliveryPolicyError
from core.integrations.service import enqueue_source
from core.org_ai.config import OrgAiConfigError
from core.reporting.formats import render
from core.reporting.service import load_report
from persistence.deps import get_header_tenant_context
from persistence.integration_store import IntegrationStore

router = APIRouter(prefix="/api/organizations/{organization_id}", tags=["reporting-and-delivery"])
MUTATION = [Depends(require_trusted_origin), Depends(require_csrf)]


class CreateIntegration(BaseModel):
    model_config = ConfigDict(extra="forbid")
    kind: str
    destination: str = Field(max_length=2048)
    event_types: list[str] = Field(min_length=1, max_length=2)


class ConfigureIntegration(BaseModel):
    model_config = ConfigDict(extra="forbid")
    version: int = Field(ge=1)
    enabled: bool
    authorized: bool
    event_types: list[str] | None = Field(default=None, min_length=1, max_length=2)


class SecretUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    version: int = Field(ge=1)
    secret: SecretStr


def store_for(org, tenant):
    if org != tenant.organization.id:
        raise HTTPException(404, "Organization not found")
    return IntegrationStore(tenant.db, org, tenant.user.id)


async def mutation(store, operation):
    try:
        result = await operation
        await store.db.commit()
        return result or {"updated": True}
    except DeliveryPolicyError as exc:
        await store.db.rollback()
        raise HTTPException(409, str(exc)) from None
    except OrgAiConfigError:
        await store.db.rollback()
        raise HTTPException(503, "Credential encryption unavailable") from None


@router.get("/integrations")
async def integrations(organization_id: uuid.UUID, tenant=Depends(get_header_tenant_context)):
    return {"items": await store_for(organization_id, tenant).list(),
            "delivery_semantics": "at-least-once", "connectivity_verified": False}


@router.post("/integrations", dependencies=MUTATION)
async def create_integration(organization_id: uuid.UUID, body: CreateIntegration,
                             tenant=Depends(get_header_tenant_context)):
    store = store_for(organization_id, tenant)
    return await mutation(store, store.create(body.kind, body.destination, body.event_types))


@router.patch("/integrations/{integration_id}", dependencies=MUTATION)
async def configure(organization_id: uuid.UUID, integration_id: uuid.UUID,
                    body: ConfigureIntegration, tenant=Depends(get_header_tenant_context)):
    store = store_for(organization_id, tenant)
    return await mutation(store, store.configure(integration_id, **body.model_dump()))


@router.post("/integrations/{integration_id}/credential", dependencies=MUTATION)
async def credential(organization_id: uuid.UUID, integration_id: uuid.UUID,
                     body: SecretUpdate, tenant=Depends(get_header_tenant_context)):
    store = store_for(organization_id, tenant)
    return await mutation(store, store.replace_secret(
        integration_id, version=body.version, secret=body.secret.get_secret_value()))


@router.delete("/integrations/{integration_id}/credential", dependencies=MUTATION)
async def revoke(organization_id: uuid.UUID, integration_id: uuid.UUID, version: int,
                 tenant=Depends(get_header_tenant_context)):
    store = store_for(organization_id, tenant)
    return await mutation(store, store.revoke(integration_id, version=version))


@router.delete("/integrations/{integration_id}", dependencies=MUTATION)
async def delete(organization_id: uuid.UUID, integration_id: uuid.UUID, version: int,
                 tenant=Depends(get_header_tenant_context)):
    store = store_for(organization_id, tenant)
    return await mutation(store, store.revoke(integration_id, version=version, delete=True))


@router.get("/deliveries")
async def deliveries(organization_id: uuid.UUID, tenant=Depends(get_header_tenant_context)):
    return {"items": await store_for(organization_id, tenant).history()}


@router.post("/deliveries/{delivery_id}/retry", dependencies=MUTATION)
async def retry(organization_id: uuid.UUID, delivery_id: uuid.UUID,
                tenant=Depends(get_header_tenant_context)):
    store = store_for(organization_id, tenant)
    return await mutation(store, store.retry(delivery_id))


@router.post("/events/{source_kind}/{source_id}", dependencies=MUTATION)
async def event(organization_id: uuid.UUID, source_kind: str, source_id: uuid.UUID,
                tenant=Depends(get_header_tenant_context)):
    store = store_for(organization_id, tenant)
    return await mutation(store, enqueue_source(
        tenant.db, organization_id, tenant.user.id, source_kind, source_id))


@router.get("/reports/{kind}/{source_id}")
async def report(organization_id: uuid.UUID, kind: str, source_id: uuid.UUID,
                 format: str = "json", tenant=Depends(get_header_tenant_context)):
    store_for(organization_id, tenant)
    try:
        snapshot = await load_report(tenant.db, organization_id, tenant.user.id, kind, source_id)
        content, media = render(snapshot, format)
    except DeliveryPolicyError as exc:
        raise HTTPException(409, str(exc)) from None
    return Response(content, media_type=media, headers={
        "Content-Disposition": f'attachment; filename="proteus-{source_id}.{format}"',
        "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff",
    })
