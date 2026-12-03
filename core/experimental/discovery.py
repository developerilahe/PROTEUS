"""Authenticated local research workflow, unavailable in production."""
from __future__ import annotations

import asyncio
import json
import os
import importlib
from pathlib import Path
from datetime import datetime, timezone
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from auth.deps import require_csrf, require_trusted_origin
from core.ratelimit import SharedRateLimiter
from persistence.deps import get_header_tenant_context
from tenancy.authz import require_admin

FLAG_NAME = "PROTEUS_ENABLE_EXPERIMENTAL_DISCOVERY"
TRUE_VALUES = frozenset({"1", "true", "yes", "on"})
DISCOVERY_LIMITER = SharedRateLimiter("user", 5, 3600)


def experimental_enabled(environ=None):
    env = os.environ if environ is None else environ
    return (str(env.get("PROTEUS_ENV", "development")).strip().lower() == "development"
            and str(env.get(FLAG_NAME, "")).lower() in TRUE_VALUES)


async def require_experimental():
    if not experimental_enabled():
        raise HTTPException(404, "Experimental discovery is unavailable")


def experimental_product():
    # Load research machinery only after the non-production flag gate.
    if not experimental_enabled():
        raise HTTPException(404, "Experimental discovery is unavailable")
    return importlib.import_module("experiments.hcd.product")


router = APIRouter(prefix="/api/experimental/discovery", tags=["experimental"],
                   dependencies=[Depends(require_experimental)])


def data_root():
    raw = os.environ.get("PROTEUS_HCD3_DATA", "")
    if not raw:
        raise HTTPException(503, "Local research data is not configured")
    path = Path(raw).resolve()
    if path.is_relative_to(Path(__file__).resolve().parents[2]) or not path.is_dir():
        raise HTTPException(503, "External research directory required")
    return path


class DiscoveryRunRequest(BaseModel):
    brand: str = Field(min_length=2, max_length=64)
    sources: list[str] = Field(min_length=1, max_length=7)
    mode: Literal["LIVE", "REPLAY"] = "REPLAY"
    limit: int = Field(default=25, ge=1, le=250)


class EvidenceRequest(BaseModel):
    identity: str = Field(min_length=3, max_length=253)
    mode: Literal["LIVE", "REPLAY"] = "REPLAY"


class ArchivedDetectionRequest(BaseModel):
    url: str = Field(min_length=1, max_length=8192)
    html: str | None = Field(default=None, max_length=2_000_000)


@router.post("/detect")
async def detect_archive(
    request: ArchivedDetectionRequest,
    tenant=Depends(get_header_tenant_context),
    _origin=Depends(require_trusted_origin),
    _csrf=Depends(require_csrf),
):
    if os.environ.get("PROTEUS_ENABLE_EXPERIMENTAL_DETECTION", "").lower() not in TRUE_VALUES:
        raise HTTPException(404, "Experimental detection is unavailable")
    if not await DISCOVERY_LIMITER.allow(tenant.db, f"hcd3:{tenant.user.id}"):
        raise HTTPException(429, "Experimental discovery limit reached")
    await tenant.db.commit()
    raw = os.environ.get("PROTEUS_EXPERIMENTAL_MODEL_DIR", "")
    checksum = os.environ.get("PROTEUS_EXPERIMENTAL_MODEL_SHA256", "")
    if not raw or len(checksum) != 64:
        raise HTTPException(503, "Pinned experimental model is not configured")
    root = Path(raw).resolve()
    if root.is_relative_to(Path(__file__).resolve().parents[2]) or not root.is_dir():
        raise HTTPException(503, "External model directory required")
    from .detection_inference import Detector
    try:
        detector = await asyncio.to_thread(Detector, root, checksum)
    except (OSError, ValueError, KeyError, TypeError):
        raise HTTPException(503, "Experimental model integrity validation failed") from None
    try:
        result = await asyncio.to_thread(detector.detect, request.url, request.html)
    except ValueError:
        raise HTTPException(422, "Invalid bounded archived evidence") from None
    return {**result, "organization_id": str(tenant.organization.id)}


@router.get("/brands")
async def list_brands(tenant=Depends(get_header_tenant_context)):
    product = experimental_product()
    return {"brands": [{"id": p.brand_id, "name": p.primary_name}
                       for p in product.profiles()],
            "sources": list(product.source_options()), "modes": ["LIVE", "REPLAY"]}


@router.get("/verification/progress")
async def verification_progress(tenant=Depends(get_header_tenant_context)):
    product = experimental_product()
    return product.verification_progress(data_root())


@router.post("/run")
async def run_discovery(
    request: DiscoveryRunRequest,
    tenant=Depends(get_header_tenant_context),
    _origin=Depends(require_trusted_origin),
    _csrf=Depends(require_csrf),
):
    if request.mode == "LIVE":
        require_admin(tenant)
    if not await DISCOVERY_LIMITER.allow(tenant.db, f"hcd3:{tenant.user.id}"):
        raise HTTPException(429, "Experimental discovery limit reached")
    await tenant.db.commit()
    try:
        product = experimental_product()
        return await asyncio.to_thread(product.execute, data_root(),
            str(tenant.organization.id), request.brand, request.sources,
            request.mode, request.limit)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from None


@router.get("/runs/{run_id}")
async def get_run(run_id: str, tenant=Depends(get_header_tenant_context)):
    try:
        product = experimental_product()
        return product.load_run(data_root(), str(tenant.organization.id), run_id)
    except (ValueError, FileNotFoundError):
        raise HTTPException(404, "Discovery run not found") from None


@router.post("/runs/{run_id}/evidence")
async def candidate_evidence(
    run_id: str, request: EvidenceRequest,
    tenant=Depends(get_header_tenant_context),
    _origin=Depends(require_trusted_origin),
    _csrf=Depends(require_csrf),
):
    run = await get_run(run_id, tenant)
    if request.identity not in {c["canonical_hostname"] for c in run["candidates"]}:
        raise HTTPException(404, "Candidate not in this authorized run")
    if request.mode == "LIVE":
        require_admin(tenant)
        product = experimental_product()
        candidate = next(c for c in run["candidates"] if c["canonical_hostname"] == request.identity)
        if not candidate["observed"]:
            raise HTTPException(409, "Selective lookups require an observed candidate")
        if not await DISCOVERY_LIMITER.allow(tenant.db, f"hcd3-evidence:{tenant.user.id}"):
            raise HTTPException(429, "Selective lookup limit reached")
        await tenant.db.commit()
        return await asyncio.to_thread(product.selective_evidence, data_root(), request.identity)
    # Explicit retained evidence: no implicit fresh lookup or active DNS.
    path = data_root() / "selective-evidence.json"
    try:
        rows = experimental_product().retained_json(path).get("results", []) if path.exists() else []
    except ValueError:
        rows = []
    def retained(row):
        try:
            age = datetime.now(timezone.utc) - datetime.fromisoformat(row["acquired_at"].replace("Z", "+00:00"))
            return 0 <= age.total_seconds() < min(30, row.get("retention_days", 30)) * 86400
        except (KeyError, ValueError, TypeError):
            return False
    return {"mode": "REPLAY", "identity": request.identity,
            "evidence": [r for r in rows if r["identity"] == request.identity and retained(r)],
            "missing_policy": "UNKNOWN", "maliciousness": "UNKNOWN",
            "note": "Retained selective lookup evidence; IP reputation is not a domain verdict"}


class ReviewDecisionRequest(BaseModel):
    review_id: str = Field(min_length=1, max_length=32)
    decision: dict = Field(default_factory=dict)


@router.get("/review")
async def get_review(tenant=Depends(get_header_tenant_context)):
    product = experimental_product()
    return product.review_items(data_root())


@router.get("/review/summary")
async def get_review_summary(tenant=Depends(get_header_tenant_context)):
    product = experimental_product()
    return product.review_summary(data_root())


@router.post("/review")
async def post_review_decision(
    request: ReviewDecisionRequest,
    tenant=Depends(get_header_tenant_context),
    _origin=Depends(require_trusted_origin),
    _csrf=Depends(require_csrf),
):
    product = experimental_product()
    try:
        return product.submit_review_decision(
            data_root(), str(tenant.organization.id), request.review_id, request.decision)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from None
