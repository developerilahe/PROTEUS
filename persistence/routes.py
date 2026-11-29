"""CP4 persistent intelligence routes (history, URL inspection history)."""
from __future__ import annotations

import logging
import uuid

from fastapi import APIRouter, Depends, HTTPException, Query, Request

from core.schemas import (
    DurableEvidenceStatusSchema,
    DurableHistoryResponse,
    HistoricalArtifactResponse,
    InvestigationComparisonResponse,
    InvestigationHistoryResponse,
    LatestObservationResponse,
    ReferenceVersionResponse,
    ScanHistoryItem,
    ScanHistoryResponse,
    ScanStatus,
    UrlInspectionDetail,
    UrlInspectionHistoryItem,
    UrlInspectionHistoryResponse,
)
from tenancy.context import TenantContext

from . import service
from .deps import get_header_tenant_context

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api", tags=["intelligence"])


def _scan_status(status: str) -> ScanStatus:
    if status == "queued":
        return ScanStatus.PENDING
    if status == "running":
        return ScanStatus.RUNNING
    if status == "completed":
        return ScanStatus.COMPLETE
    return ScanStatus.FAILED


@router.get("/scans", response_model=ScanHistoryResponse)
async def list_scans(
    tenant: TenantContext = Depends(get_header_tenant_context),
    limit: int = Query(default=20, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
) -> ScanHistoryResponse:
    scans = await service.list_scans(
        tenant.db,
        organization_id=tenant.organization.id,
        limit=limit,
        offset=offset,
    )
    return ScanHistoryResponse(
        items=[
            ScanHistoryItem(
                scan_id=scan.id,
                brand=scan.brand,
                status=_scan_status(scan.status),
                progress_pct=scan.progress_pct,
                current_step=scan.current_step,
                findings_count=scan.findings_so_far,
                created_at=scan.created_at,
                started_at=scan.started_at,
                completed_at=scan.completed_at,
            )
            for scan in scans
        ],
        next_offset=offset + limit if len(scans) == limit else None,
    )


@router.get("/url-inspections", response_model=UrlInspectionHistoryResponse)
async def list_url_inspections(
    tenant: TenantContext = Depends(get_header_tenant_context),
    limit: int = Query(default=20, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
) -> UrlInspectionHistoryResponse:
    inspections = await service.list_url_inspections(
        tenant.db,
        organization_id=tenant.organization.id,
        limit=limit,
        offset=offset,
    )
    return UrlInspectionHistoryResponse(
        items=[
            UrlInspectionHistoryItem(
                inspection_id=row.id,
                submitted_url=row.submitted_url,
                hostname=row.hostname,
                status=row.status,
                risk_score=row.risk_score,
                severity=row.severity,
                confidence_score=row.confidence_score,
                created_at=row.created_at,
            )
            for row in inspections
        ],
        next_offset=offset + limit if len(inspections) == limit else None,
    )


@router.get(
    "/url-inspections/{inspection_id}", response_model=UrlInspectionDetail
)
async def get_url_inspection(
    inspection_id: uuid.UUID,
    tenant: TenantContext = Depends(get_header_tenant_context),
) -> UrlInspectionDetail:
    inspection = await service.get_url_inspection(
        tenant.db,
        organization_id=tenant.organization.id,
        inspection_id=inspection_id,
    )
    if inspection is None:
        raise HTTPException(status_code=404, detail="URL inspection not found")
    try:
        record = service.url_inspection_record(inspection)
    except service.PersistenceError:
        logger.error(
            "Stored URL inspection payload is unreadable (id=%s)", inspection.id
        )
        raise HTTPException(
            status_code=500, detail="Stored URL inspection cannot be read"
        ) from None
    return UrlInspectionDetail(
        inspection_id=inspection.id,
        submitted_url=inspection.submitted_url,
        hostname=inspection.hostname,
        registrable=inspection.registrable,
        status=inspection.status,
        created_at=inspection.created_at,
        evaluated_at=inspection.evaluated_at,
        failure_code=inspection.failure_code,
        failure_message=inspection.failure_message,
        result=record.evaluation,
    )


# ---------------------------------------------------------------------------
# DIE-09: durable evidence history. Every route requires the existing tenant
# context (organization header + active membership) and stays bounded/stable.
# ---------------------------------------------------------------------------


def _durable_manager(request: Request):
    manager = getattr(request.app.state, "db", None)
    if manager is None:
        raise HTTPException(status_code=503, detail="Database is unavailable")
    return manager


@router.get("/durable/observations", response_model=DurableHistoryResponse)
async def durable_observations(
    request: Request,
    entity: str = Query(default="", max_length=253),
    entity_type: str = Query(default="domain", max_length=32),
    evidence_type: str | None = Query(default=None, max_length=64),
    limit: int = Query(default=20, ge=1, le=100),
    offset: int = Query(default=0, ge=0, le=100_000),
    tenant: TenantContext = Depends(get_header_tenant_context),
) -> DurableHistoryResponse:
    if not entity:
        raise HTTPException(status_code=400, detail="entity is required")
    return DurableHistoryResponse(**await service.entity_observation_history(
        _durable_manager(request),
        organization_id=tenant.organization.id,
        entity_type=entity_type, entity=entity,
        evidence_type=evidence_type, limit=limit, offset=offset,
    ))


@router.get("/durable/observations/latest", response_model=LatestObservationResponse)
async def durable_latest_observation(
    request: Request,
    entity: str = Query(default="", max_length=253),
    entity_type: str = Query(default="domain", max_length=32),
    evidence_type: str = Query(default="", max_length=64),
    tenant: TenantContext = Depends(get_header_tenant_context),
) -> LatestObservationResponse:
    if not entity or not evidence_type:
        raise HTTPException(
            status_code=400, detail="entity and evidence_type are required"
        )
    return LatestObservationResponse(**await service.latest_comparable_observation(
        _durable_manager(request),
        organization_id=tenant.organization.id,
        entity_type=entity_type, entity=entity, evidence_type=evidence_type,
    ))


@router.get("/durable/investigations", response_model=InvestigationHistoryResponse)
async def durable_investigations(
    request: Request,
    tenant: TenantContext = Depends(get_header_tenant_context),
    limit: int = Query(default=20, ge=1, le=100),
    offset: int = Query(default=0, ge=0, le=100_000),
) -> InvestigationHistoryResponse:
    return InvestigationHistoryResponse(**await service.investigation_history(
        _durable_manager(request),
        organization_id=tenant.organization.id,
        db=tenant.db, limit=limit, offset=offset,
    ))


@router.get(
    "/durable/investigations/compare", response_model=InvestigationComparisonResponse
)
async def durable_compare_investigations(
    request: Request,
    a: uuid.UUID,
    b: uuid.UUID,
    tenant: TenantContext = Depends(get_header_tenant_context),
) -> InvestigationComparisonResponse:
    return InvestigationComparisonResponse(**await service.compare_investigations(
        _durable_manager(request),
        organization_id=tenant.organization.id, db=tenant.db,
        investigation_a=str(a), investigation_b=str(b),
    ))


@router.get(
    "/durable/investigations/{investigation_id}/evidence",
    response_model=DurableEvidenceStatusSchema,
)
async def durable_investigation_evidence(
    request: Request,
    investigation_id: uuid.UUID,
    tenant: TenantContext = Depends(get_header_tenant_context),
) -> DurableEvidenceStatusSchema:
    return DurableEvidenceStatusSchema(**await service.investigation_evidence_status(
        _durable_manager(request),
        organization_id=tenant.organization.id, db=tenant.db,
        investigation_id=str(investigation_id),
    ))


@router.get("/durable/artifacts/{artifact_id}", response_model=HistoricalArtifactResponse)
async def durable_artifact(
    request: Request,
    artifact_id: uuid.UUID,
    tenant: TenantContext = Depends(get_header_tenant_context),
) -> HistoricalArtifactResponse:
    return HistoricalArtifactResponse(**await service.get_historical_artifact(
        _durable_manager(request),
        organization_id=tenant.organization.id, artifact_id=str(artifact_id),
    ))


@router.get(
    "/durable/references/{reference_id}/versions",
    response_model=ReferenceVersionResponse,
)
async def durable_reference_versions(
    request: Request,
    reference_id: str,
    tenant: TenantContext = Depends(get_header_tenant_context),
    brand: str | None = Query(default=None, max_length=120),
) -> ReferenceVersionResponse:
    return ReferenceVersionResponse(**await service.reference_profile_versions(
        _durable_manager(request),
        organization_id=tenant.organization.id,
        reference_id=reference_id[:128], brand=brand,
    ))
