"""Authenticated organization AI settings; credential material is write-only."""
from __future__ import annotations

import os
import uuid
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field, SecretStr

from auth.deps import require_csrf, require_trusted_origin
from core.ai_config import (
    ORG_AI_APPROVED_MODELS, is_approved_model, is_demo_mode_enabled,
    is_demo_organization, is_supported_provider,
)
from persistence.deps import get_header_tenant_context
from persistence.org_ai_store import OrgAiStore
from persistence.ai_usage import read_organization_usage

from .config import OrgAiAction, OrgAiConfigError, OrgAiStaleVersion
from .crypto import CredentialCrypto, CredentialIntegrityError, CredentialKeyConfigError
from .permissions import can

router = APIRouter(prefix="/api/organizations/{organization_id}/ai", tags=["organization-ai"])


class SettingsUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    mode: str
    provider: str | None = None
    model: str | None = None
    external_ai_authorized: bool = False
    version: int = Field(ge=0)


class CredentialUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    provider: str
    api_key: SecretStr
    version: int = Field(ge=1)


def _authorized_org(organization_id: uuid.UUID, tenant: Any, action: OrgAiAction | str) -> uuid.UUID:
    if organization_id != tenant.organization.id:
        raise HTTPException(404, "Organization not found")
    if not can(tenant.role, action):
        raise HTTPException(403, "Organization AI permission denied")
    return organization_id


def _settings_input(mode: str, provider: str | None, model: str | None) -> tuple[str, str | None, str | None]:
    if mode == "DISABLED":
        if provider is not None or model is not None:
            raise HTTPException(422, "Disabled mode cannot select a provider")
        return mode, None, None
    if mode not in ("MANAGED", "BYOK") or not is_supported_provider(provider) or not is_approved_model(model):
        raise HTTPException(422, "Unsupported AI mode, provider or model")
    return mode, provider, model


def _store(request: Request) -> OrgAiStore:
    manager = getattr(request.app.state, "db", None)
    if manager is None:
        raise HTTPException(503, "Organization AI configuration unavailable")
    return OrgAiStore(manager)


def _crypto() -> CredentialCrypto:
    try:
        return CredentialCrypto.from_env()
    except CredentialKeyConfigError:
        raise HTTPException(503, "Credential encryption unavailable") from None


async def _read(store: OrgAiStore, org: uuid.UUID, actor: uuid.UUID,
                manager: Any = None) -> dict[str, Any]:
    record = await store.read(org, actor=actor)
    managed = os.environ.get("PROTEUS_ORG_AI_MANAGED_ENABLED", "").lower() == "true"
    if manager is None:
        manager = getattr(store, "_sessions", None)
    result: dict[str, Any] = {
        "mode": "DISABLED", "provider": None, "model": None,
        "credential_configured": False, "credential_status": "NONE",
        "external_ai_authorized": False, "version": 0, "managed_enabled": managed,
        "allowed_providers": [{
            "id": "gemini", "label": "Google Gemini",
            "models": [{"id": model, "label": model} for model in sorted(ORG_AI_APPROVED_MODELS)],
        }],
        "usage": await _read_usage(manager, org, actor),
    }
    if record is not None:
        view = record.view()
        result.update({
            "mode": view.mode, "provider": view.provider_id, "model": view.model_id,
            "credential_configured": view.credential_configured,
            "credential_status": view.credential_status,
            "credential_ref": view.credential_ref,
            "credential_created_at": view.credential_created_at,
            "credential_rotated_at": view.credential_rotated_at,
            "credential_revoked_at": view.credential_revoked_at,
            "external_ai_authorized": view.external_ai_authorized,
            "version": view.version, "updated_at": view.updated_at,
        })
    if result["mode"] == "DISABLED":
        availability = "DISABLED"
    elif not result["external_ai_authorized"]:
        availability = "RESTRICTED_CONTEXT"
    elif result["mode"] == "MANAGED":
        availability = ("AVAILABLE" if managed and os.environ.get("GEMINI_API_KEY", "").strip()
                        else "MANAGED_NOT_ENABLED")
    elif result["mode"] == "BYOK":
        availability = "BYOK_NOT_CONFIGURED" if not result["credential_configured"] else "AVAILABLE"
        if availability == "AVAILABLE":
            try:
                CredentialCrypto.from_env()
            except CredentialKeyConfigError:
                availability = "CONFIGURATION_ERROR"
    else:
        availability = "CONFIGURATION_ERROR"
    # PEEP-05-DEMO: demo organizations use anonymous Kilo access with no
    # credentials. Report AVAILABLE so the UI enables the AI features; the
    # anonymous transport is wired at request time by the gateway.
    if is_demo_mode_enabled() and is_demo_organization(org):
        availability = "AVAILABLE"
    result["availability"] = availability
    return result


async def _read_usage(manager: Any, org: uuid.UUID, actor: uuid.UUID) -> dict[str, Any]:
    """Read organization AI usage from the usage ledger.

    Falls back to an unavailable status when the database is not reachable, so
    the settings read never fails closed on usage accounting.
    """
    if manager is None:
        return {"status": "UNAVAILABLE", "reason": "database_unavailable"}
    try:
        return await read_organization_usage(manager, org, actor)
    except Exception:  # noqa: BLE001 - usage readback must not block settings
        return {"status": "UNAVAILABLE", "reason": "usage_read_failed"}


def _conflict(exc: OrgAiStaleVersion) -> HTTPException:
    return HTTPException(409, "stale_config_version")


@router.get("/settings")
async def read_settings(
    organization_id: uuid.UUID, request: Request,
    tenant: Any = Depends(get_header_tenant_context),
) -> dict[str, Any]:
    org = _authorized_org(organization_id, tenant, OrgAiAction.READ)
    return await _read(
        _store(request), org, tenant.user.id,
        manager=getattr(request.app.state, "db", None),
    )


@router.patch("/settings")
async def update_settings(
    organization_id: uuid.UUID, body: SettingsUpdate, request: Request,
    tenant: Any = Depends(get_header_tenant_context),
    _origin: None = Depends(require_trusted_origin),
    _csrf: None = Depends(require_csrf),
) -> dict[str, Any]:
    org = _authorized_org(organization_id, tenant, OrgAiAction.CONFIGURE)
    mode, provider, model = _settings_input(body.mode, body.provider, body.model)
    store = _store(request)
    current = await store.read(org, actor=tenant.user.id)
    if body.external_ai_authorized != (
        current.external_ai_authorized if current is not None else False
    ):
        _authorized_org(org, tenant, OrgAiAction.AUTHORIZE_EXTERNAL)
    if current is not None and current.credential_status == "ACTIVE" and provider != current.provider_id:
        raise HTTPException(409, "Revoke the existing credential before changing provider")
    try:
        await store.upsert_settings(
            org, tenant.user.id, mode=mode, provider_id=provider,
            model_id=model, external_ai_authorized=body.external_ai_authorized,
            expected_version=body.version,
        )
    except OrgAiStaleVersion as exc:
        raise _conflict(exc) from None
    return await _read(
        store, org, tenant.user.id,
        manager=getattr(request.app.state, "db", None),
    )


@router.post("/credential")
async def replace_credential(
    organization_id: uuid.UUID, body: CredentialUpdate, request: Request,
    tenant: Any = Depends(get_header_tenant_context),
    _origin: None = Depends(require_trusted_origin),
    _csrf: None = Depends(require_csrf),
) -> dict[str, Any]:
    org = _authorized_org(organization_id, tenant, OrgAiAction.SET_CREDENTIAL)
    store = _store(request)
    record = await store.read(org, actor=tenant.user.id)
    if record is None or record.mode != "BYOK" or body.provider != record.provider_id:
        raise HTTPException(409, "Configure BYOK and its approved provider first")
    crypto = _crypto()
    ref = uuid.uuid4().hex
    try:
        nonce, ciphertext, key_id = crypto.encrypt(
            organization_id=org, provider_id=body.provider,
            credential_ref=ref, plaintext=body.api_key.get_secret_value(),
        )
    except OrgAiConfigError:
        raise HTTPException(422, "Invalid credential format") from None
    try:
        await store.set_credential(
            org, tenant.user.id, credential_ref=ref, nonce=nonce,
            ciphertext=ciphertext, key_id=key_id, expected_version=body.version,
        )
    except OrgAiStaleVersion:
        raise HTTPException(409, "stale_config_version") from None
    return await _read(store, org, tenant.user.id)


@router.delete("/credential")
async def revoke_credential(
    organization_id: uuid.UUID, version: int, request: Request,
    tenant: Any = Depends(get_header_tenant_context),
    _origin: None = Depends(require_trusted_origin),
    _csrf: None = Depends(require_csrf),
) -> dict[str, Any]:
    org = _authorized_org(organization_id, tenant, OrgAiAction.REVOKE_CREDENTIAL)
    store = _store(request)
    try:
        await store.revoke_credential(org, tenant.user.id, expected_version=version)
    except OrgAiStaleVersion:
        raise HTTPException(409, "stale_config_version") from None
    return await _read(store, org, tenant.user.id)


@router.post("/credential/rotate")
async def rotate_credential(
    organization_id: uuid.UUID, version: int, request: Request,
    tenant: Any = Depends(get_header_tenant_context),
    _origin: None = Depends(require_trusted_origin),
    _csrf: None = Depends(require_csrf),
) -> dict[str, Any]:
    org = _authorized_org(organization_id, tenant, OrgAiAction.ROTATE_CREDENTIAL)
    store = _store(request)
    record = await store.read(org, actor=tenant.user.id)
    if record is None or record.credential_status != "ACTIVE" or record.version != version:
        raise HTTPException(409, "stale_config_version")
    crypto = _crypto()
    try:
        value = crypto.decrypt(
            organization_id=org, provider_id=record.provider_id,
            credential_ref=record.credential_ref, key_id=record.credential_key_id,
            nonce=record.credential_nonce, ciphertext=record.credential_ciphertext,
        )
        nonce, ciphertext, key_id = crypto.encrypt(
            organization_id=org, provider_id=record.provider_id,
            credential_ref=record.credential_ref, plaintext=value,
        )
    except CredentialIntegrityError:
        raise HTTPException(503, "Credential integrity failure") from None
    try:
        await store.rotate_credential(org, tenant.user.id, nonce=nonce,
                                      ciphertext=ciphertext, key_id=key_id,
                                      expected_version=version)
    except OrgAiStaleVersion:
        raise HTTPException(409, "stale_config_version") from None
    return await _read(store, org, tenant.user.id)
