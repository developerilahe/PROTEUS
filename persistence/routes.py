"""CP4 persistent intelligence routes (history, URL inspection history)."""
from __future__ import annotations

import logging
import uuid

from fastapi import APIRouter, Depends, HTTPException, Query

from core.schemas import (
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
