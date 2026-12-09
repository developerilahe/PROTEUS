"""CP4 persistent intelligence routes (history, URL inspection history)."""
from __future__ import annotations

import base64
import binascii
import logging
import uuid
from collections.abc import Mapping
from typing import Any
from email import policy
from email.parser import BytesParser

from fastapi import APIRouter, Depends, HTTPException, Query, Request

from datetime import datetime, timezone

from auth.deps import require_csrf, require_trusted_origin
from core.schemas import (
    AlertAcknowledgeResponse,
    AlertDetailResponse,
    AlertLinksResponse,
    AlertListResponse,
    DurableEvidenceStatusSchema,
    DurableHistoryResponse,
    HistoricalArtifactResponse,
    InvestigationComparisonResponse,
    InvestigationHistoryResponse,
    LatestObservationResponse,
    ManualInvestigationRequest,
    ManualInvestigationResponse,
    MonitoringHealthResponse,
    MonitoringHistoryResponse,
    MonitoringJobListResponse,
    MonitoringJobStatusResponse,
    ReferenceAssetBase64Request,
    ReferenceAssetResponse,
    ReferenceProfileCreateRequest,
    ReferenceProfileResponse,
    ReferenceVersionCreateRequest,
    ReferenceVersionDetailResponse,
    ReferenceVersionResponse,
    RelationshipClusterChangesResponse,
    RelationshipClusterDetailResponse,
    RelationshipClusterListResponse,
    RelationshipClusterMembersResponse,
    RelationshipEdgeRecord,
    RelationshipEvidenceListResponse,
    RelationshipGraphResponse,
    RelationshipListResponse,
    RelationshipVersionListResponse,
    ScheduleConfigRequest,
    ScheduleResponse,
    ScanHistoryItem,
    ScanHistoryResponse,
    ScanStatus,
    UrlInspectionDetail,
    UrlInspectionHistoryItem,
    UrlInspectionHistoryResponse,
    WatchlistCreateRequest,
    WatchlistListResponse,
    WatchlistResponse,
    WatchlistUpdateRequest,
)
from tenancy.context import TenantContext

from . import service
from .deps import get_header_tenant_context, require_scan_creator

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


# ---------------------------------------------------------------------------
# DIE-09C: authenticated, tenant-scoped reference management. All writes go
# through DurableEvidenceStore and all reads re-check provider policy and
# permission. No filesystem path is accepted or returned by these routes.
# ---------------------------------------------------------------------------

_MAX_MULTIPART_BYTES = 12 * 1024 * 1024


def _reference_error(exc: service.PersistenceError) -> HTTPException:
    if isinstance(exc, service.ReferencePermissionDenied):
        return HTTPException(status_code=403, detail="Reference permission denied")
    if isinstance(exc, service.PayloadTooLarge):
        return HTTPException(status_code=413, detail="Reference asset too large")
    if isinstance(exc, service.ReferenceNotFound):
        return HTTPException(status_code=404, detail="Reference not found")
    if isinstance(exc, service.PersistenceConflict):
        return HTTPException(status_code=409, detail=str(exc)[:120])
    if isinstance(exc, service.ReferenceValidationError):
        return HTTPException(status_code=400, detail=str(exc)[:120])
    return HTTPException(status_code=502, detail="Durable reference write unavailable")


def _unavailable(result: dict) -> HTTPException:
    return HTTPException(status_code=503, detail=str(result.get("reason") or "unavailable")[:120])


def _multipart_fields(body: bytes, content_type: str) -> dict[str, tuple[bytes, str | None]]:
    """Parse a bounded multipart body with the standard library only."""
    header = (
        f"Content-Type: {content_type}\r\nMIME-Version: 1.0\r\n\r\n"
    ).encode("utf-8")
    message = BytesParser(policy=policy.default).parsebytes(header + body)
    if not message.is_multipart():
        raise ValueError("invalid multipart body")
    fields: dict[str, tuple[bytes, str | None]] = {}
    for part in message.iter_parts():
        name = part.get_param("name", header="content-disposition")
        if not name:
            continue
        fields[str(name)] = (
            part.get_payload(decode=True) or b"", part.get_filename()
        )
    return fields


def _text_field(fields: dict[str, tuple[bytes, str | None]], name: str,
                default: str = "") -> str:
    value = fields.get(name, (b"", None))[0]
    return value.decode("utf-8", "replace")[:512] or default


@router.post("/durable/references/profiles", response_model=ReferenceProfileResponse)
async def create_reference_profile_route(
    req: ReferenceProfileCreateRequest,
    request: Request,
    tenant: TenantContext = Depends(get_header_tenant_context),
    _origin: None = Depends(require_trusted_origin),
    _csrf: None = Depends(require_csrf),
) -> ReferenceProfileResponse:
    require_scan_creator(tenant.role)
    try:
        result = await service.create_reference_profile(
            _durable_manager(request), organization_id=tenant.organization.id,
            created_by=str(tenant.user.id), brand=req.brand,
            official_domains=req.official_domains, aliases=req.aliases,
            source=req.source, permission=req.permission,
            data_use_restrictions=req.data_use_restrictions,
        )
    except service.PersistenceError as exc:
        raise _reference_error(exc) from None
    if not result.get("available"):
        raise _unavailable(result)
    return ReferenceProfileResponse(**result)


@router.get("/durable/references/profiles/{reference_id}",
            response_model=ReferenceProfileResponse)
async def get_reference_profile_route(
    reference_id: str,
    request: Request,
    tenant: TenantContext = Depends(get_header_tenant_context),
) -> ReferenceProfileResponse:
    return ReferenceProfileResponse(**await service.get_reference_profile(
        _durable_manager(request), organization_id=tenant.organization.id,
        reference_id=reference_id[:128],
    ))


@router.post("/durable/references/assets", response_model=ReferenceAssetResponse)
async def create_reference_asset_base64(
    req: ReferenceAssetBase64Request,
    request: Request,
    tenant: TenantContext = Depends(get_header_tenant_context),
    _origin: None = Depends(require_trusted_origin),
    _csrf: None = Depends(require_csrf),
) -> ReferenceAssetResponse:
    require_scan_creator(tenant.role)
    try:
        data = base64.b64decode(req.content_base64, validate=True)
    except (binascii.Error, ValueError):
        raise HTTPException(status_code=400, detail="Invalid base64 asset") from None
    try:
        result = await service.register_reference_asset(
            _durable_manager(request), organization_id=tenant.organization.id,
            data=data, media_type=req.media_type, purpose=req.purpose,
            source=req.source, permission=req.permission,
            data_use_restrictions=req.data_use_restrictions,
        )
    except service.PersistenceError as exc:
        raise _reference_error(exc) from None
    if not result.get("available"):
        raise _unavailable(result)
    return ReferenceAssetResponse(**result)


@router.post("/durable/references/assets/upload", response_model=ReferenceAssetResponse)
async def create_reference_asset_multipart(
    request: Request,
    tenant: TenantContext = Depends(get_header_tenant_context),
    _origin: None = Depends(require_trusted_origin),
    _csrf: None = Depends(require_csrf),
) -> ReferenceAssetResponse:
    require_scan_creator(tenant.role)
    declared = request.headers.get("content-length")
    if declared:
        try:
            if int(declared) > _MAX_MULTIPART_BYTES:
                raise HTTPException(status_code=413, detail="Multipart body too large")
        except ValueError:
            raise HTTPException(status_code=400, detail="Invalid content length") from None
    body = await request.body()
    if len(body) > _MAX_MULTIPART_BYTES:
        raise HTTPException(status_code=413, detail="Multipart body too large")
    try:
        fields = _multipart_fields(body, request.headers.get("content-type", ""))
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid multipart body") from None
    if "file" not in fields:
        raise HTTPException(status_code=400, detail="Asset file is required")
    restrictions = _text_field(fields, "data_use_restrictions").split(",")
    try:
        result = await service.register_reference_asset(
            _durable_manager(request), organization_id=tenant.organization.id,
            data=fields["file"][0],
            media_type=_text_field(fields, "media_type", "image/png"),
            purpose=_text_field(fields, "purpose", "reference_asset"),
            source=_text_field(fields, "source", "local reference fixture"),
            permission=_text_field(fields, "permission", "LOCAL_REGISTERED"),
            data_use_restrictions=[value.strip() for value in restrictions if value.strip()],
        )
    except service.PersistenceError as exc:
        raise _reference_error(exc) from None
    if not result.get("available"):
        raise _unavailable(result)
    return ReferenceAssetResponse(**result)


@router.post("/durable/references/versions", response_model=ReferenceVersionDetailResponse)
async def create_reference_version_route(
    req: ReferenceVersionCreateRequest,
    request: Request,
    tenant: TenantContext = Depends(get_header_tenant_context),
    _origin: None = Depends(require_trusted_origin),
    _csrf: None = Depends(require_csrf),
) -> ReferenceVersionDetailResponse:
    require_scan_creator(tenant.role)
    try:
        result = await service.create_reference_version(
            _durable_manager(request), organization_id=tenant.organization.id,
            reference_id=req.reference_id,
            version=req.version, asset_ids=req.asset_ids,
            source=req.source, permission=req.permission,
            data_use_restrictions=req.data_use_restrictions,
            created_by=str(tenant.user.id),
        )
    except service.PersistenceError as exc:
        raise _reference_error(exc) from None
    if not result.get("available"):
        raise _unavailable(result)
    return ReferenceVersionDetailResponse(**result)


@router.get("/durable/references/versions/{version_id}",
            response_model=ReferenceVersionDetailResponse)
async def get_reference_version_route(
    version_id: str,
    request: Request,
    tenant: TenantContext = Depends(get_header_tenant_context),
) -> ReferenceVersionDetailResponse:
    return ReferenceVersionDetailResponse(**await service.get_reference_version(
        _durable_manager(request), organization_id=tenant.organization.id,
        version_id=version_id[:128],
    ))


@router.get("/durable/references/{reference_id}/versions",
            response_model=ReferenceVersionResponse)
async def durable_reference_versions_with_alias(
    request: Request,
    reference_id: str,
    tenant: TenantContext = Depends(get_header_tenant_context),
    brand: str | None = Query(default=None, max_length=120),
) -> ReferenceVersionResponse:
    """Alias of the existing versions listing, bound to the same tenant context."""
    return await durable_reference_versions(
        request, reference_id=reference_id, tenant=tenant, brand=brand,
    )


# ---------------------------------------------------------------------------
# DIE-11: bounded, authenticated relationship reads. Every route is scoped to
# the active organization and returns descriptive associations only. There is
# no generic graph query, no campaign verdict and no inherited threat claim.
# ---------------------------------------------------------------------------


def _relationship_store(request: Request):
    store = service.relationship_store(_durable_manager(request))
    if store is None:
        raise HTTPException(status_code=503, detail="Relationship store unavailable")
    return store


def _relationship_bad_request(exc: Exception) -> HTTPException:
    return HTTPException(status_code=400, detail="Invalid relationship query")


@router.get(
    "/relationships/entities/{entity}/relationships",
    response_model=RelationshipListResponse,
)
async def get_entity_relationships_route(
    entity: str,
    request: Request,
    tenant: TenantContext = Depends(get_header_tenant_context),
    limit: int = Query(default=50, ge=1, le=200),
    cursor: str | None = Query(default=None, max_length=512),
) -> RelationshipListResponse:
    store = _relationship_store(request)
    try:
        payload = await store.get_entity_relationships(
            tenant.organization.id, entity[:512], limit=limit, cursor=cursor,
        )
    except ValueError as exc:
        raise _relationship_bad_request(exc) from None
    return RelationshipListResponse(**payload)


@router.get(
    "/relationships/investigations/{investigation_id}/clusters",
    response_model=RelationshipClusterListResponse,
)
async def get_investigation_clusters_route(
    investigation_id: uuid.UUID,
    tenant: TenantContext = Depends(get_header_tenant_context),
    limit: int = Query(default=20, ge=1, le=200),
    offset: int = Query(default=0, ge=0, le=1000),
) -> RelationshipClusterListResponse:
    payload = await service.list_investigation_clusters(
        tenant.db, tenant_id=tenant.organization.id,
        investigation_id=investigation_id, limit=limit, offset=offset,
    )
    return RelationshipClusterListResponse(**payload)


@router.get(
    "/relationships/clusters/{cluster_id}",
    response_model=RelationshipClusterDetailResponse,
)
async def get_relationship_cluster_route(
    cluster_id: uuid.UUID,
    request: Request,
    tenant: TenantContext = Depends(get_header_tenant_context),
    version: int | None = Query(default=None, ge=1),
) -> RelationshipClusterDetailResponse:
    store = _relationship_store(request)
    payload = await store.get_cluster(
        tenant.organization.id, cluster_id, version=version,
    )
    if payload is None:
        raise HTTPException(status_code=404, detail="Relationship cluster not found")
    metadata = payload.get("metadata") or {}
    return RelationshipClusterDetailResponse(
        cluster_id=str(payload.get("cluster_id")),
        cluster_key=str(payload.get("cluster_key") or "") or None,
        status=payload.get("status"),
        current_version=payload.get("current_version"),
        current_version_id=str(payload["current_version_id"])
        if payload.get("current_version_id") else None,
        created_at=payload.get("created_at"),
        updated_at=payload.get("updated_at"),
        version=payload.get("version") or {},
        members=list(payload.get("members") or []),
        restrictions=list(payload.get("restrictions") or []),
        category=str(metadata.get("category") or None) or None,
    )


@router.get(
    "/relationships/clusters/{cluster_id}/members",
    response_model=RelationshipClusterMembersResponse,
)
async def get_relationship_cluster_members_route(
    cluster_id: uuid.UUID,
    request: Request,
    tenant: TenantContext = Depends(get_header_tenant_context),
    version: int | None = Query(default=None, ge=1),
    limit: int = Query(default=50, ge=1, le=200),
    cursor: str | None = Query(default=None, max_length=512),
) -> RelationshipClusterMembersResponse:
    store = _relationship_store(request)
    try:
        payload = await store.get_cluster_members(
            tenant.organization.id, cluster_id, version=version,
            limit=limit, cursor=cursor,
        )
    except ValueError as exc:
        raise _relationship_bad_request(exc) from None
    return RelationshipClusterMembersResponse(**payload)


@router.get(
    "/relationships/clusters/{cluster_id}/evidence",
    response_model=RelationshipEvidenceListResponse,
)
async def get_relationship_cluster_evidence_route(
    cluster_id: uuid.UUID,
    tenant: TenantContext = Depends(get_header_tenant_context),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0, le=1000),
) -> RelationshipEvidenceListResponse:
    payload = await service.list_cluster_supporting_evidence(
        tenant.db, tenant_id=tenant.organization.id,
        cluster_id=cluster_id, limit=limit, offset=offset,
    )
    return RelationshipEvidenceListResponse(**payload)


@router.get(
    "/relationships/clusters/{cluster_id}/versions",
    response_model=RelationshipVersionListResponse,
)
async def get_relationship_cluster_versions_route(
    cluster_id: uuid.UUID,
    request: Request,
    tenant: TenantContext = Depends(get_header_tenant_context),
    limit: int = Query(default=50, ge=1, le=200),
    cursor: str | None = Query(default=None, max_length=512),
) -> RelationshipVersionListResponse:
    store = _relationship_store(request)
    try:
        payload = await store.list_cluster_versions(
            tenant.organization.id, cluster_id, limit=limit, cursor=cursor,
        )
    except ValueError as exc:
        raise _relationship_bad_request(exc) from None
    return RelationshipVersionListResponse(**payload)


@router.get(
    "/relationships/clusters/{cluster_id}/changes",
    response_model=RelationshipClusterChangesResponse,
)
async def get_relationship_cluster_changes_route(
    cluster_id: uuid.UUID,
    request: Request,
    tenant: TenantContext = Depends(get_header_tenant_context),
    since_version: int | None = Query(default=None, ge=1),
    to_version: int | None = Query(default=None, ge=1),
) -> RelationshipClusterChangesResponse:
    store = _relationship_store(request)
    payload = await store.cluster_changes(
        tenant.organization.id, cluster_id,
        since_version=since_version, to_version=to_version,
    )
    return RelationshipClusterChangesResponse(**payload)


@router.get("/relationships/graph", response_model=RelationshipGraphResponse)
async def get_relationship_graph_route(
    tenant: TenantContext = Depends(get_header_tenant_context),
    entity: str | None = Query(default=None, max_length=512),
    relationship_type: str | None = Query(default=None, max_length=64),
    status: str | None = Query(default=None, max_length=16),
    limit: int = Query(default=50, ge=1, le=100),
    offset: int = Query(default=0, ge=0, le=1000),
) -> RelationshipGraphResponse:
    payload = await service.list_graph_edges(
        tenant.db, tenant_id=tenant.organization.id,
        entity=entity, relationship_type=relationship_type, status=status,
        limit=limit, offset=offset,
    )
    return RelationshipGraphResponse(**payload)


# ---------------------------------------------------------------------------
# DIE-12: bounded, authenticated monitoring APIs. Reads are tenant-scoped and
# ordered; mutations require owner/admin/member, trusted origin and CSRF.
# There is deliberately no scheduler-execution route: automatic execution is
# disabled and can only be supplied by an explicit, controlled activation
# context in process.
# ---------------------------------------------------------------------------


def _monitoring_manager(request: Request):
    manager = getattr(request.app.state, "db", None)
    if manager is None:
        raise HTTPException(status_code=503, detail="Database is unavailable")
    return manager


def _require_monitoring_writer(role: str) -> None:
    if role not in ("owner", "admin", "member"):
        raise HTTPException(status_code=403, detail="Your role cannot change monitoring")


def _monitoring_error(payload: dict[str, Any], status: int = 503) -> None:
    if not payload.get("available"):
        raise HTTPException(status_code=status, detail=str(payload.get("reason") or "unavailable")[:120])


@router.post("/monitoring/watchlists", response_model=WatchlistResponse)
async def create_monitoring_watchlist(
    req: WatchlistCreateRequest,
    request: Request,
    tenant: TenantContext = Depends(get_header_tenant_context),
    _origin: None = Depends(require_trusted_origin),
    _csrf: None = Depends(require_csrf),
) -> WatchlistResponse:
    _require_monitoring_writer(tenant.role)
    return WatchlistResponse(**await service.watchlist_create(
        _monitoring_manager(request), tenant_id=tenant.organization.id,
        creator=str(tenant.user.id), payload=req.model_dump(),
    ))


@router.get("/monitoring/watchlists", response_model=WatchlistListResponse)
async def list_monitoring_watchlists(
    request: Request,
    tenant: TenantContext = Depends(get_header_tenant_context),
    limit: int = Query(default=20, ge=1, le=100),
    offset: int = Query(default=0, ge=0, le=100_000),
) -> WatchlistListResponse:
    return WatchlistListResponse(**await service.watchlist_list(
        _monitoring_manager(request), tenant_id=tenant.organization.id,
        limit=limit, offset=offset,
    ))


@router.get("/monitoring/watchlists/{item_id}", response_model=WatchlistResponse)
async def get_monitoring_watchlist(
    item_id: str,
    request: Request,
    tenant: TenantContext = Depends(get_header_tenant_context),
) -> WatchlistResponse:
    return WatchlistResponse(**await service.watchlist_get(
        _monitoring_manager(request), tenant_id=tenant.organization.id,
        item_id=item_id[:128],
    ))


@router.patch("/monitoring/watchlists/{item_id}", response_model=WatchlistResponse)
async def edit_monitoring_watchlist(
    item_id: str,
    req: WatchlistUpdateRequest,
    request: Request,
    tenant: TenantContext = Depends(get_header_tenant_context),
    _origin: None = Depends(require_trusted_origin),
    _csrf: None = Depends(require_csrf),
) -> WatchlistResponse:
    _require_monitoring_writer(tenant.role)
    return WatchlistResponse(**await service.watchlist_transition(
        _monitoring_manager(request), tenant_id=tenant.organization.id,
        item_id=item_id[:128], action="edit", changes=req.model_dump(exclude_none=True),
    ))


@router.post("/monitoring/watchlists/{item_id}/pause", response_model=WatchlistResponse)
async def pause_monitoring_watchlist(
    item_id: str, request: Request,
    tenant: TenantContext = Depends(get_header_tenant_context),
    _origin: None = Depends(require_trusted_origin),
    _csrf: None = Depends(require_csrf),
) -> WatchlistResponse:
    _require_monitoring_writer(tenant.role)
    return WatchlistResponse(**await service.watchlist_transition(
        _monitoring_manager(request), tenant_id=tenant.organization.id,
        item_id=item_id[:128], action="pause",
    ))


@router.post("/monitoring/watchlists/{item_id}/resume", response_model=WatchlistResponse)
async def resume_monitoring_watchlist(
    item_id: str, request: Request,
    tenant: TenantContext = Depends(get_header_tenant_context),
    _origin: None = Depends(require_trusted_origin),
    _csrf: None = Depends(require_csrf),
) -> WatchlistResponse:
    _require_monitoring_writer(tenant.role)
    return WatchlistResponse(**await service.watchlist_transition(
        _monitoring_manager(request), tenant_id=tenant.organization.id,
        item_id=item_id[:128], action="resume",
    ))


@router.post("/monitoring/watchlists/{item_id}/archive", response_model=WatchlistResponse)
async def archive_monitoring_watchlist(
    item_id: str, request: Request,
    tenant: TenantContext = Depends(get_header_tenant_context),
    _origin: None = Depends(require_trusted_origin),
    _csrf: None = Depends(require_csrf),
) -> WatchlistResponse:
    _require_monitoring_writer(tenant.role)
    return WatchlistResponse(**await service.watchlist_transition(
        _monitoring_manager(request), tenant_id=tenant.organization.id,
        item_id=item_id[:128], action="archive",
    ))


@router.post(
    "/monitoring/watchlists/{item_id}/investigate",
    response_model=ManualInvestigationResponse,
)
async def manual_monitoring_investigation(
    item_id: str,
    req: ManualInvestigationRequest,
    request: Request,
    tenant: TenantContext = Depends(get_header_tenant_context),
    _origin: None = Depends(require_trusted_origin),
    _csrf: None = Depends(require_csrf),
) -> ManualInvestigationResponse:
    _require_monitoring_writer(tenant.role)
    # Only server-supplied activation can authorise execution; caller body is
    # context only. No collection is started by this route.
    activation = getattr(request.app.state, "monitoring_activation", None)
    context = dict(activation) if isinstance(activation, Mapping) else {}
    context["note"] = (req.note or "")[:512]
    result = await service.watchlist_transition(
        _monitoring_manager(request), tenant_id=tenant.organization.id,
        item_id=item_id[:128], action="manual", changes=context,
    )
    item = result.get("item") or {}
    return ManualInvestigationResponse(
        item_id=str(item.get("item_id") or item_id)[:128],
        entity=str(item.get("entity") or "")[:253],
        allowed=bool(item.get("allowed", False)),
        reasons=[str(value)[:64] for value in (item.get("reasons") or ())[:12]],
        requested_at=item.get("requested_at"),
        policy_version=item.get("policy_version"),
        available=bool(result.get("available")),
        reason=str(result.get("reason") or "monitoring_store_unavailable"),
    )


@router.put("/monitoring/schedules/{item_id}", response_model=ScheduleResponse)
async def configure_monitoring_schedule(
    item_id: str,
    req: ScheduleConfigRequest,
    request: Request,
    tenant: TenantContext = Depends(get_header_tenant_context),
    _origin: None = Depends(require_trusted_origin),
    _csrf: None = Depends(require_csrf),
) -> ScheduleResponse:
    _require_monitoring_writer(tenant.role)
    existing = await service.watchlist_get(
        _monitoring_manager(request), tenant_id=tenant.organization.id, item_id=item_id[:128]
    )
    if not existing.get("available"):
        raise HTTPException(status_code=404, detail="Watchlist item not found")
    return ScheduleResponse(**await service.schedule_configure(
        _monitoring_manager(request), tenant_id=tenant.organization.id,
        item_id=item_id[:128], payload=req.model_dump(),
    ))


@router.get("/monitoring/schedules/{item_id}", response_model=ScheduleResponse)
async def get_monitoring_schedule(
    item_id: str, request: Request,
    tenant: TenantContext = Depends(get_header_tenant_context),
) -> ScheduleResponse:
    return ScheduleResponse(**await service.schedule_get(
        _monitoring_manager(request), tenant_id=tenant.organization.id,
        item_id=item_id[:128],
    ))


@router.get("/monitoring/jobs", response_model=MonitoringJobListResponse)
async def list_monitoring_jobs(
    request: Request,
    tenant: TenantContext = Depends(get_header_tenant_context),
    item_id: str | None = Query(default=None, max_length=128),
    limit: int = Query(default=20, ge=1, le=100),
    offset: int = Query(default=0, ge=0, le=100_000),
) -> MonitoringJobListResponse:
    return MonitoringJobListResponse(**await service.job_history(
        _monitoring_manager(request), tenant_id=tenant.organization.id,
        item_id=item_id, limit=limit, offset=offset,
    ))


@router.get("/monitoring/jobs/{job_id}", response_model=MonitoringJobStatusResponse)
async def get_monitoring_job(
    job_id: str, request: Request,
    tenant: TenantContext = Depends(get_header_tenant_context),
) -> MonitoringJobStatusResponse:
    return MonitoringJobStatusResponse(**await service.job_status(
        _monitoring_manager(request), tenant_id=tenant.organization.id,
        job_id=job_id[:128],
    ))


@router.get("/monitoring/overview")
async def monitoring_overview(
    request: Request,
    tenant: TenantContext = Depends(get_header_tenant_context),
) -> dict[str, Any]:
    """Compose the existing monitoring contracts into the envelope the UI reads.

    No new monitoring state or storage: watchlists, jobs, history and health are
    the existing services, combined here so /monitoring/overview is not a 404.
    """
    manager = _monitoring_manager(request)
    health = service.monitoring_health(manager)
    watchlists = await service.watchlist_list(
        manager, tenant_id=tenant.organization.id, limit=100, offset=0
    )
    jobs = await service.job_history(
        manager, tenant_id=tenant.organization.id, item_id=None, limit=50, offset=0
    )
    history = await service.monitoring_history(
        manager, tenant_id=tenant.organization.id, limit=20, offset=0
    )
    entities = watchlists.get("items") or []
    available = bool(health.get("available")) and bool(watchlists.get("available", True))
    return {
        **health,
        "status": "AVAILABLE" if available else "UNAVAILABLE",
        "available": available,
        "reason": health.get("reason") or watchlists.get("reason"),
        "entities": entities,
        "watches": entities,
        "watchlists": entities,
        "jobs": jobs.get("items") or [],
        "history": history.get("items") or [],
        "generated_at": datetime.now(timezone.utc).isoformat(),
    }


@router.get("/monitoring/health", response_model=MonitoringHealthResponse)
async def monitoring_health(request: Request) -> MonitoringHealthResponse:
    payload = service.monitoring_health(_monitoring_manager(request))
    return MonitoringHealthResponse(**payload)


@router.get("/monitoring/alerts", response_model=AlertListResponse)
async def list_monitoring_alerts(
    request: Request,
    tenant: TenantContext = Depends(get_header_tenant_context),
    limit: int = Query(default=20, ge=1, le=100),
    offset: int = Query(default=0, ge=0, le=100_000),
) -> AlertListResponse:
    return AlertListResponse(**await service.alert_inbox(
        _monitoring_manager(request), tenant_id=tenant.organization.id,
        limit=limit, offset=offset,
    ))


@router.get("/monitoring/alerts/{alert_id}", response_model=AlertDetailResponse)
async def get_monitoring_alert(
    alert_id: str, request: Request,
    tenant: TenantContext = Depends(get_header_tenant_context),
) -> AlertDetailResponse:
    result = await service.alert_detail(
        _monitoring_manager(request), tenant_id=tenant.organization.id,
        alert_id=alert_id[:128],
    )
    _monitoring_error(result, 404)
    return AlertDetailResponse(**result["alert"])


@router.post("/monitoring/alerts/{alert_id}/acknowledge", response_model=AlertAcknowledgeResponse)
async def acknowledge_monitoring_alert(
    alert_id: str, request: Request,
    tenant: TenantContext = Depends(get_header_tenant_context),
    _origin: None = Depends(require_trusted_origin),
    _csrf: None = Depends(require_csrf),
) -> AlertAcknowledgeResponse:
    _require_monitoring_writer(tenant.role)
    return AlertAcknowledgeResponse(**await service.alert_acknowledge(
        _monitoring_manager(request), tenant_id=tenant.organization.id,
        alert_id=alert_id[:128], actor=str(tenant.user.id),
    ))


@router.get("/monitoring/alerts/{alert_id}/links", response_model=AlertLinksResponse)
async def monitoring_alert_links(
    alert_id: str, request: Request,
    tenant: TenantContext = Depends(get_header_tenant_context),
) -> AlertLinksResponse:
    return AlertLinksResponse(**await service.alert_links(
        _monitoring_manager(request), tenant_id=tenant.organization.id,
        alert_id=alert_id[:128],
    ))


@router.get("/monitoring/history", response_model=MonitoringHistoryResponse)
async def get_monitoring_history(
    request: Request,
    tenant: TenantContext = Depends(get_header_tenant_context),
    limit: int = Query(default=20, ge=1, le=100),
    offset: int = Query(default=0, ge=0, le=100_000),
) -> MonitoringHistoryResponse:
    return MonitoringHistoryResponse(**await service.monitoring_history(
        _monitoring_manager(request), tenant_id=tenant.organization.id,
        limit=limit, offset=offset,
    ))

