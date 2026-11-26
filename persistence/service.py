"""Persistent scan and URL-inspection services.

Database rows are the source of truth. Scanner objects exist in memory only for
the duration of one execution; nothing important is stored solely in process.
"""
from __future__ import annotations

import hashlib
import json
import logging
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import select, text, update
from sqlalchemy.ext.asyncio import AsyncSession

from core.schemas import (
    ClusterSchema,
    DiscoveryCandidateSchema,
    FindingSchema,
    ScanRequest,
    ScanResults,
    UrlRiskEvaluation,
)
from db.models import (
    OrganizationMembership,
    Scan,
    ScanCluster,
    ScanFinding,
    ScanSummary,
    UrlInspection,
)
from tenancy.db_context import set_organization_context

from .config import PAYLOAD_VERSION, PersistenceSettings

logger = logging.getLogger(__name__)

MAX_PAYLOAD_BYTES = 1_048_576

# Discovery candidates reuse scan_findings rows as a discriminator so CP9.1B
# needs no schema migration. They carry no risk score and are partitioned out
# on load, so they never appear as evidence-backed findings.
DISCOVERY_CANDIDATE_STATUS = "DISCOVERY CANDIDATE"


class PersistenceError(RuntimeError):
    pass


class PayloadTooLarge(PersistenceError):
    pass


class UnsupportedPayloadVersion(PersistenceError):
    pass


class IncompleteScan(PersistenceError):
    pass


class PersistenceConflict(PersistenceError):
    pass


@dataclass(frozen=True)
class ClaimedScan:
    scan: Scan
    request: ScanRequest


@dataclass(frozen=True)
class UrlInspectionRecord:
    inspection: UrlInspection
    evaluation: UrlRiskEvaluation | None


def now_utc() -> datetime:
    return datetime.now(timezone.utc)


def _check_size(payload: Any, maximum: int = MAX_PAYLOAD_BYTES) -> None:
    size = len(
        json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    )
    if size > maximum:
        raise PayloadTooLarge(f"Stored payload exceeds the {maximum}-byte limit")


async def create_scan(
    db: AsyncSession,
    *,
    organization_id: uuid.UUID,
    created_by_user_id: uuid.UUID,
    request: ScanRequest,
) -> Scan:
    scan = Scan(
        organization_id=organization_id,
        created_by_user_id=created_by_user_id,
        brand=request.brand,
        scan_pass=request.scan_pass.value,
        online_enrich=request.online_enrich,
        inspect_websites=request.inspect_websites,
        allowlist=list(request.allowlist),
        status="queued",
        progress_pct=0,
        current_step="queued",
    )
    db.add(scan)
    await db.flush()
    return scan


async def claim_scan(
    db: AsyncSession,
    *,
    scan_id: uuid.UUID,
    organization_id: uuid.UUID,
    worker_id: str,
    lease_seconds: int,
) -> ClaimedScan | None:
    now = now_utc()
    result = await db.execute(
        update(Scan)
        .where(
            Scan.id == scan_id,
            Scan.organization_id == organization_id,
            Scan.status == "queued",
        )
        .values(
            status="running",
            worker_id=worker_id,
            started_at=now,
            lease_expires_at=now + timedelta(seconds=lease_seconds),
            current_step="starting",
            progress_pct=0,
            updated_at=now,
        )
        .execution_options(synchronize_session=False)
    )
    if result.rowcount != 1:
        await db.rollback()
        return None
    scan = (
        await db.execute(
            select(Scan).where(
                Scan.id == scan_id, Scan.organization_id == organization_id
            )
        )
    ).scalar_one()
    request = ScanRequest(
        brand=scan.brand,
        scan_pass=scan.scan_pass,
        online_enrich=scan.online_enrich,
        inspect_websites=scan.inspect_websites,
        allowlist=list(scan.allowlist or []),
    )
    return ClaimedScan(scan=scan, request=request)


async def update_progress_in_session(
    db: AsyncSession,
    *,
    scan_id: uuid.UUID,
    organization_id: uuid.UUID,
    worker_id: str,
    lease_seconds: int,
    progress_pct: int | None = None,
    current_step: str | None = None,
    domains_total: int | None = None,
    domains_processed: int | None = None,
    findings_so_far: int | None = None,
) -> bool:
    values: dict[str, Any] = {
        "updated_at": now_utc(),
        "lease_expires_at": now_utc() + timedelta(seconds=lease_seconds),
    }
    if progress_pct is not None:
        values["progress_pct"] = max(0, min(100, progress_pct))
    if current_step is not None:
        values["current_step"] = current_step[:80]
    if domains_total is not None:
        values["domains_total"] = max(0, domains_total)
    if domains_processed is not None:
        values["domains_processed"] = max(0, domains_processed)
    if findings_so_far is not None:
        values["findings_so_far"] = max(0, findings_so_far)
    result = await db.execute(
        update(Scan)
        .where(
            Scan.id == scan_id,
            Scan.organization_id == organization_id,
            Scan.status == "running",
            Scan.worker_id == worker_id,
        )
        .values(**values)
        .execution_options(synchronize_session=False)
    )
    return result.rowcount == 1


async def persist_results(
    manager,
    *,
    scan_id: uuid.UUID,
    organization_id: uuid.UUID,
    worker_id: str,
    results: ScanResults,
) -> None:
    """Persist findings, clusters, summary and completion atomically."""
    findings = results.findings
    clusters = results.clusters

    finding_rows: list[ScanFinding] = []
    for position, finding in enumerate(findings):
        payload = finding.model_dump(mode="json")
        _check_size(payload)
        FindingSchema.model_validate(payload)
        finding_rows.append(
            ScanFinding(
                scan_id=scan_id,
                organization_id=organization_id,
                position=position,
                domain=finding.candidate.domain,
                ascii_form=finding.candidate.ascii_form,
                registrable=finding.candidate.registrable,
                tier=finding.tier.value,
                score=finding.score,
                similarity_pct=finding.similarity_pct,
                status=finding.status.value,
                payload_version=PAYLOAD_VERSION,
                payload=payload,
            )
        )

    for offset, candidate in enumerate(results.discovery_candidates):
        payload = candidate.model_dump(mode="json")
        payload["disposition"] = "DISCOVERY_CANDIDATE"
        # CP9.1F: carry the true (uncapped) total in the first candidate row so
        # it survives reload without a schema migration.
        if offset == 0:
            payload["discovery_candidates_total"] = results.discovery_candidates_total
        _check_size(payload)
        DiscoveryCandidateSchema.model_validate(candidate.model_dump(mode="json"))
        finding_rows.append(
            ScanFinding(
                scan_id=scan_id,
                organization_id=organization_id,
                position=len(findings) + offset,
                domain=candidate.domain,
                ascii_form=candidate.ascii_form,
                registrable=candidate.registrable,
                tier="N/A",
                score=0,
                similarity_pct=0,
                status=DISCOVERY_CANDIDATE_STATUS,
                payload_version=PAYLOAD_VERSION,
                payload=payload,
            )
        )

    cluster_rows: list[ScanCluster] = []
    for position, cluster in enumerate(clusters):
        payload = cluster.model_dump(mode="json")
        _check_size(payload)
        ClusterSchema.model_validate(payload)
        canonical = json.dumps(
            payload, separators=(",", ":"), sort_keys=True
        ).encode("utf-8")
        cluster_rows.append(
            ScanCluster(
                scan_id=scan_id,
                organization_id=organization_id,
                position=position,
                cluster_key=hashlib.sha256(canonical).hexdigest(),
                asn=str(cluster.asn)[:64],
                ip=str(cluster.ip)[:45],
                threats=cluster.threats,
                confidence=cluster.confidence,
                highest_severity=cluster.highest_severity,
                member_count=len(cluster.members),
                payload_version=PAYLOAD_VERSION,
                payload=payload,
            )
        )

    geo_payload = [point.model_dump(mode="json") for point in results.geo]
    for payload in (results.tiers, results.impact, geo_payload):
        _check_size(payload)

    async with manager.session() as db:
        try:
            await set_organization_context(db, organization_id)
            db.add_all(finding_rows)
            db.add_all(cluster_rows)
            db.add(
                ScanSummary(
                    scan_id=scan_id,
                    organization_id=organization_id,
                    generated_count=results.generated,
                    tier_counts=results.tiers,
                    impact=results.impact,
                    geo=geo_payload,
                    payload_version=PAYLOAD_VERSION,
                )
            )
            await db.flush()
            completed = await db.execute(
                update(Scan)
                .where(
                    Scan.id == scan_id,
                    Scan.organization_id == organization_id,
                    Scan.status == "running",
                    Scan.worker_id == worker_id,
                )
                .values(
                    status="completed",
                    progress_pct=100,
                    current_step="complete",
                    findings_so_far=len(findings),
                    domains_processed=results.generated,
                    completed_at=now_utc(),
                    updated_at=now_utc(),
                    lease_expires_at=None,
                )
                .execution_options(synchronize_session=False)
            )
            if completed.rowcount != 1:
                raise PersistenceConflict("Scan is no longer owned by this worker")
            await db.commit()
        except Exception:
            await db.rollback()
            raise


async def mark_failed(
    manager,
    *,
    scan_id: uuid.UUID,
    organization_id: uuid.UUID,
    worker_id: str,
    failure_code: str,
    failure_message: str,
) -> None:
    async with manager.session() as db:
        await set_organization_context(db, organization_id)
        await db.execute(
            update(Scan)
            .where(
                Scan.id == scan_id,
                Scan.organization_id == organization_id,
                Scan.status == "running",
                Scan.worker_id == worker_id,
            )
            .values(
                status="failed",
                failure_code=failure_code[:40],
                failure_message=failure_message[:500],
                current_step="failed",
                completed_at=now_utc(),
                updated_at=now_utc(),
                lease_expires_at=None,
            )
            .execution_options(synchronize_session=False)
        )
        await db.commit()


async def load_results(db: AsyncSession, scan: Scan) -> ScanResults:
    summary = await db.get(ScanSummary, scan.id)
    if summary is None:
        raise IncompleteScan("Scan has no persisted summary")
    if summary.payload_version != PAYLOAD_VERSION:
        raise UnsupportedPayloadVersion(
            f"Unsupported summary payload version {summary.payload_version}"
        )

    finding_rows = (
        await db.execute(
            select(ScanFinding)
            .where(ScanFinding.scan_id == scan.id)
            .order_by(ScanFinding.position)
        )
    ).scalars().all()
    cluster_rows = (
        await db.execute(
            select(ScanCluster)
            .where(ScanCluster.scan_id == scan.id)
            .order_by(ScanCluster.position)
        )
    ).scalars().all()

    findings: list[FindingSchema] = []
    discovery_candidates: list[DiscoveryCandidateSchema] = []
    stored_candidate_total: int | None = None
    for row in finding_rows:
        if row.payload_version != PAYLOAD_VERSION:
            raise UnsupportedPayloadVersion(
                f"Unsupported finding payload version {row.payload_version}"
            )
        if row.status == DISCOVERY_CANDIDATE_STATUS:
            payload = dict(row.payload)
            payload.pop("disposition", None)
            stored = payload.pop("discovery_candidates_total", None)
            if isinstance(stored, int) and stored >= 0:
                stored_candidate_total = stored
            discovery_candidates.append(DiscoveryCandidateSchema.model_validate(payload))
        else:
            findings.append(FindingSchema.model_validate(row.payload))

    clusters: list[ClusterSchema] = []
    for row in cluster_rows:
        if row.payload_version != PAYLOAD_VERSION:
            raise UnsupportedPayloadVersion(
                f"Unsupported cluster payload version {row.payload_version}"
            )
        clusters.append(ClusterSchema.model_validate(row.payload))

    evidence_tier_counts: dict[str, int] = {}
    for finding in findings:
        tier = finding.primary_threat_tier or finding.threat_assessment.threat_risk_tier
        evidence_tier_counts[tier] = evidence_tier_counts.get(tier, 0) + 1

    return ScanResults(
        scan_id=scan.id,
        brand=scan.brand,
        scan_pass=scan.scan_pass,
        online_enrich=scan.online_enrich,
        inspect_websites=scan.inspect_websites,
        generated=summary.generated_count,
        tiers=dict(summary.tier_counts),
        impact=dict(summary.impact),
        findings=findings,
        geo=summary.geo,
        clusters=clusters,
        discovery_candidates=discovery_candidates,
        discovery_candidates_total=(
            stored_candidate_total
            if stored_candidate_total is not None
            else len(discovery_candidates)
        ),
        # Old scans only retain a capped sample: their count is a lower bound.
        discovery_candidates_total_is_exact=stored_candidate_total is not None,
        evidence_tier_counts=evidence_tier_counts,
        completed_at=scan.completed_at or scan.created_at,
    )


async def list_scans(
    db: AsyncSession,
    *,
    organization_id: uuid.UUID,
    limit: int,
    offset: int,
) -> list[Scan]:
    return list(
        (
            await db.execute(
                select(Scan)
                .where(Scan.organization_id == organization_id)
                .order_by(Scan.created_at.desc())
                .limit(limit)
                .offset(offset)
            )
        )
        .scalars()
        .all()
    )


async def persist_url_success(
    db: AsyncSession,
    *,
    organization_id: uuid.UUID,
    created_by_user_id: uuid.UUID,
    evaluation: UrlRiskEvaluation,
    max_bytes: int,
) -> UrlInspection:
    payload = evaluation.model_dump(mode="json")
    _check_size(payload, max_bytes)
    UrlRiskEvaluation.model_validate(payload)
    inspection = UrlInspection(
        organization_id=organization_id,
        created_by_user_id=created_by_user_id,
        submitted_url=evaluation.url,
        hostname=evaluation.hostname,
        registrable=evaluation.registrable,
        status="completed",
        risk_score=evaluation.risk_score,
        severity=evaluation.severity.value,
        confidence_score=evaluation.confidence_score,
        confidence_level=evaluation.confidence_level,
        payload_version=PAYLOAD_VERSION,
        result=payload,
        evaluated_at=evaluation.evaluated_at,
    )
    db.add(inspection)
    await db.flush()
    return inspection


async def persist_url_failure(
    db: AsyncSession,
    *,
    organization_id: uuid.UUID,
    created_by_user_id: uuid.UUID,
    submitted_url: str,
    failure_code: str,
    failure_message: str,
) -> UrlInspection:
    inspection = UrlInspection(
        organization_id=organization_id,
        created_by_user_id=created_by_user_id,
        submitted_url=submitted_url,
        status="failed",
        payload_version=PAYLOAD_VERSION,
        failure_code=failure_code[:40],
        failure_message=failure_message[:500],
        evaluated_at=now_utc(),
    )
    db.add(inspection)
    await db.flush()
    return inspection


def url_inspection_record(inspection: UrlInspection) -> UrlInspectionRecord:
    evaluation = None
    if inspection.status == "completed" and inspection.result is not None:
        if inspection.payload_version != PAYLOAD_VERSION:
            raise UnsupportedPayloadVersion(
                f"Unsupported URL payload version {inspection.payload_version}"
            )
        evaluation = UrlRiskEvaluation.model_validate(inspection.result)
    return UrlInspectionRecord(inspection=inspection, evaluation=evaluation)


async def list_url_inspections(
    db: AsyncSession,
    *,
    organization_id: uuid.UUID,
    limit: int,
    offset: int,
) -> list[UrlInspection]:
    return list(
        (
            await db.execute(
                select(UrlInspection)
                .where(UrlInspection.organization_id == organization_id)
                .order_by(UrlInspection.created_at.desc())
                .limit(limit)
                .offset(offset)
            )
        )
        .scalars()
        .all()
    )


async def get_url_inspection(
    db: AsyncSession,
    *,
    organization_id: uuid.UUID,
    inspection_id: uuid.UUID,
) -> UrlInspection | None:
    return (
        await db.execute(
            select(UrlInspection).where(
                UrlInspection.id == inspection_id,
                UrlInspection.organization_id == organization_id,
            )
        )
    ).scalar_one_or_none()


_last_cleanup: float = 0.0


async def cleanup_url_inspections(
    manager, settings: PersistenceSettings, *, force: bool = False
) -> int:
    global _last_cleanup
    now = time.monotonic()
    if not force and now - _last_cleanup < settings.cleanup_interval_seconds:
        return 0
    cutoff = now_utc() - timedelta(days=settings.url_retention_days)
    async with manager.session() as db:
        deleted = (
            await db.execute(
                text("SELECT public.cleanup_url_inspections(:cutoff, :batch)"),
                {"cutoff": cutoff, "batch": settings.cleanup_batch},
            )
        ).scalar_one()
        await db.commit()
    _last_cleanup = now
    if deleted:
        logger.info(
            "URL inspection retention removed %s row(s) older than %s",
            deleted,
            cutoff.date().isoformat(),
        )
    return int(deleted or 0)


async def recover_on_startup(
    manager, *, worker_id: str, limit: int = 100
) -> list[tuple[uuid.UUID, uuid.UUID]]:
    async with manager.session() as db:
        interrupted = (
            await db.execute(
                text("SELECT public.recover_interrupted_scans(:worker, 0)"),
                {"worker": worker_id},
            )
        ).scalar_one()
        await db.commit()
    if interrupted:
        logger.warning(
            "Marked %s interrupted scan(s) as failed during startup", interrupted
        )
    async with manager.session() as db:
        rows = (
            await db.execute(
                text("SELECT scan_id, organization_id FROM public.list_queued_scans(:limit)"),
                {"limit": limit},
            )
        ).all()
    return [(row[0], row[1]) for row in rows]
