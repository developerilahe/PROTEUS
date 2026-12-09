"""Persistent scan and URL-inspection services.

Database rows are the source of truth. Scanner objects exist in memory only for
the duration of one execution; nothing important is stored solely in process.
"""
from __future__ import annotations

import base64
import hashlib
import importlib
import inspect
import json
import logging
import time
import uuid
from io import BytesIO
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Iterable, Mapping

from sqlalchemy import select, text, update
from sqlalchemy.ext.asyncio import AsyncSession

from core.schemas import (
    ClusterSchema,
    DiscoveryCandidateSchema,
    FindingSchema,
    ScanRequest,
    ScanResults,
    UnifiedAssessmentEnvelope,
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

# DIE-09: parallel-authored modules may not exist yet. Import defensively and
# fail closed to explicit unavailable outcomes; never fabricate durable state.
try:
    from persistence.durable_store import DurableEvidenceStore  # type: ignore
except Exception:  # noqa: BLE001 - authored in parallel; absence is unavailable
    DurableEvidenceStore = None  # type: ignore
try:
    from core.artifacts import ArtifactStorage  # type: ignore
except Exception:  # noqa: BLE001
    ArtifactStorage = None  # type: ignore
try:
    from core.temporal.engine import ChangeEngine  # type: ignore
except Exception:  # noqa: BLE001
    ChangeEngine = None  # type: ignore

from core.intelligence.adapters import (
    derived_lineage,
    observation_temporal_view,
    observations_from_url_evaluation,
    temporal_index,
)
from core.providers.enforcement import (
    DownstreamOperation,
    EnforcementDecision,
    RuntimeMode,
    classify_runtime,
    enforce_sink,
    provider_identity_views,
)
try:
    from core.temporal.change import wrap_value
except Exception:  # noqa: BLE001 - comparison stays explicitly unavailable
    wrap_value = None  # type: ignore
try:
    from core.artifacts.storage import artifact_id_for, sha256_hex as asset_sha256
except Exception:  # noqa: BLE001 - asset identity stays unavailable
    artifact_id_for = None  # type: ignore
    asset_sha256 = None  # type: ignore
try:
    # DIE-08 image validation is the single bound/format gate for reference bytes.
    from core.visual.analyzer import _load_image
except Exception:  # noqa: BLE001
    _load_image = None  # type: ignore

from core.visual.config import VisualConfig
from core.visual.reference import normalize_domain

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


class ReferenceValidationError(PersistenceError):
    pass


class ReferencePermissionDenied(PersistenceError):
    pass


class ReferenceNotFound(PersistenceError):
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


def project_unified_assessment(payload: Mapping[str, Any] | Any) -> UnifiedAssessmentEnvelope:
    """Project a stored DIE-10 envelope without recomputing or rewriting it.

    Historical payloads have no envelope and deserialize to the explicit
    UNAVAILABLE default; malformed/untrusted values never become an assessment.
    """
    if not isinstance(payload, Mapping):
        return UnifiedAssessmentEnvelope.unavailable("invalid_stored_assessment")
    raw = payload.get("unified_assessment")
    if raw is None:
        return UnifiedAssessmentEnvelope()
    try:
        envelope = UnifiedAssessmentEnvelope.model_validate(raw)
    except Exception:  # noqa: BLE001 - fail closed, never fabricate an assessment
        return UnifiedAssessmentEnvelope.unavailable("invalid_stored_assessment")
    if envelope.enforcement != "SHADOW_EXPERIMENTAL":
        return UnifiedAssessmentEnvelope.unavailable("unsupported_assessment_policy")
    return envelope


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
    impact_payload = dict(results.impact)
    relationship_payload = None
    if getattr(results, "relationship_associations", None) is not None:
        relationship_payload = results.relationship_associations.model_dump(mode="json")
        # Store additive DIE-11 context in the existing JSONB envelope without
        # a new migration; the key is stripped on read-back.
        impact_payload["_die11_relationship_associations"] = relationship_payload
    for payload in (results.tiers, impact_payload, geo_payload):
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
                    impact=impact_payload,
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
            finding = FindingSchema.model_validate(row.payload)
            # DIE-10: projection only; historical payloads stay untouched.
            finding.unified_assessment = project_unified_assessment(row.payload)
            findings.append(finding)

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

    impact_restored = dict(summary.impact)
    relationship_restored = impact_restored.pop("_die11_relationship_associations", None)
    relationship_associations = None
    if isinstance(relationship_restored, dict):
        try:
            from core.schemas import RelationshipAssociationSummary

            relationship_associations = RelationshipAssociationSummary.model_validate(
                relationship_restored
            )
        except Exception:  # noqa: BLE001 - legacy payload stays readable
            relationship_associations = None

    return ScanResults(
        scan_id=scan.id,
        brand=scan.brand,
        scan_pass=scan.scan_pass,
        online_enrich=scan.online_enrich,
        inspect_websites=scan.inspect_websites,
        generated=summary.generated_count,
        tiers=dict(summary.tier_counts),
        impact=impact_restored,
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
        relationship_associations=relationship_associations,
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
        # DIE-10: read-only projection; no URL re-evaluation or rewriting.
        evaluation.unified_assessment = project_unified_assessment(inspection.result)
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


# ===========================================================================
# DIE-09: durable evidence, provenance policy and change detection
# ===========================================================================

MAX_DURABLE_ITEMS = 20
MAX_DURABLE_BYTES = 1_048_576

# Reference assets are bounded by the same DIE-08 image gate used by the visual
# analyzer, capped so the artifact sink can always return them as base64.
_MAX_REFERENCE_ASSET_BYTES = MAX_DURABLE_BYTES
_REFERENCE_MEDIA_FORMATS = {
    "image/png": "PNG", "image/jpeg": "JPEG", "image/webp": "WEBP",
    "image/gif": "GIF", "image/bmp": "BMP",
}
# A registered asset is bytes only. These rights are checked independently at
# every sink; collection or upload never grants them.
_REFERENCE_DENIED_PERMISSIONS = frozenset({
    "NONE", "DENIED", "UNAUTHORIZED", "UNPERMITTED", "RESEARCH_ONLY",
    "NO_CUSTOMER_DISPLAY", "NO_EXPORT", "NO_DERIVED", "NO_PERSISTENCE",
    "EXPERIMENTAL_ONLY", "EXPERIMENTAL_DISCOVERY",
})

# Explicitly never enter a durable production store or a customer-facing
# surface. Collection rights are checked separately and never imply these.
_DURABLE_BLOCKED_PROVIDERS = frozenset({"whoisds", "google_web_risk"})
_CUSTOMER_FACING_BLOCKED = frozenset({"dnsniffer", "whoisfreaks"})
# Experimental discovery datasets (DIE-05A/05B/05C) are never promoted into
# durable production evidence, even when hashed or aggregated.
_EXPERIMENTAL_DATASET_TOKENS = frozenset({
    "RESEARCH_ONLY", "EXPERIMENTAL_ONLY", "NO_PERSISTENCE", "NO_DERIVED",
    "NO_CUSTOMER_DISPLAY", "NO_EXPORT", "EXPERIMENTAL_DISCOVERY",
})

_RECORD_KEYS = frozenset({
    "observation_id", "domain", "evidence_type", "dimension", "provider_id",
    "provider_record_id", "source_id", "upstream_source", "source", "source_times",
    "observed_at", "collected_at", "available_at", "expires_at", "derived_at",
    "polarity", "value", "status", "fingerprint", "request_id", "reliability",
    "error_class", "independence", "freshness", "collection_outcome",
    "evidence_polarity", "observation_freshness", "provenance", "entity_scope",
    "scope_key", "tenant_id", "transform_id", "transformation_version",
    "derived_from", "input_scope", "negative_kind", "reason_code",
    "current_observation_credit", "license_ref", "attribution",
    "data_use_restrictions", "observation_source_group", "correlated_with",
    "comparison_parameters", "algorithm_version", "reference_version",
    "uncertainty", "capability", "entity_type", "investigation_id",
    "artifact_id", "content_type", "metadata", "canonical_entity",
    "source_record_id", "content_fingerprint", "source_observed_at",
    "comparison_fields", "comparison_kind", "artifact_metadata", "permission",
    "reference", "schema_version", "lifecycle_status",
    "source_observed_at_known", "data_provenance",
})

_HISTORY_METHODS = ("list_history", "history", "get_history")
_INVESTIGATION_METHODS = (
    "list_investigation_observations", "list_investigations",
    "list_investigation_history", "list_history",
)
_OBSERVATION_WRITE_METHODS = (
    "put_observation", "record_observation", "add_observation",
)
_ARTIFACT_READ_METHODS = ("get_artifact", "read_artifact")
_ARTIFACT_WRITE_METHODS = ("put_artifact", "write_artifact", "store_artifact")
_REFERENCE_METHODS = (
    "list_reference_versions", "get_reference_versions", "reference_versions",
    "list_profiles", "get_reference_profile",
)
_RETENTION_METHODS = ("retention_apply", "apply_retention", "retention_dry_run", "cleanup")
_COMPARISON_METHODS = ("compare", "compare_observations", "detect_changes", "evaluate")


@dataclass(frozen=True)
class DurableOutcome:
    """Fail-closed result of one durable write attempt."""

    available: bool
    reason: str
    accepted_observations: int = 0
    observation_ids: tuple[str, ...] = ()
    artifact_ids: tuple[str, ...] = ()
    denied: tuple[dict[str, Any], ...] = ()
    temporal: dict[str, Any] = field(default_factory=dict)
    lineage: dict[str, Any] = field(default_factory=dict)
    comparison: dict[str, Any] | None = None
    reference: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "available": self.available,
            "reason": self.reason,
            "accepted_observations": self.accepted_observations,
            "observation_ids": list(self.observation_ids)[:MAX_DURABLE_ITEMS],
            "artifact_ids": list(self.artifact_ids)[:MAX_DURABLE_ITEMS],
            "denied": list(self.denied)[:MAX_DURABLE_ITEMS],
            "temporal": self.temporal,
            "lineage": self.lineage,
            "comparison": self.comparison,
            "reference": self.reference,
        }


def _construct_component(cls, manager) -> Any:
    """Construct a parallel-authored component without guessing a live config."""
    if cls is None:
        return None
    factory = getattr(cls, "from_manager", None)
    if callable(factory):
        try:
            constructed = factory(manager)
            if constructed is not None:
                return constructed
        except Exception:  # noqa: BLE001 - constructed component must be usable
            pass
    for args in ((manager,), ()):  # no kwargs: never invent configuration
        try:
            return cls(*args)
        except Exception:  # noqa: BLE001
            continue
    return None


def durable_components(manager, *, store=None, artifacts_storage=None, engine=None):
    """Resolve optional durable components; absent components stay unavailable."""
    if store is not None or artifacts_storage is not None or engine is not None:
        return store, artifacts_storage, engine
    cached = getattr(manager, "_die09_components", None)
    if cached is None:
        cached = (
            _construct_component(DurableEvidenceStore, manager),
            # Artifact bytes are written by the store's injected ArtifactStorage;
            # constructing a second backend here would duplicate durable bytes.
            None,
            _construct_component(ChangeEngine, manager),
        )
        try:
            setattr(manager, "_die09_components", cached)
        except Exception:  # noqa: BLE001 - manager may be a lightweight fake
            pass
    return cached


async def _invoke(obj, names: Iterable[str], payload: dict[str, Any], *,
                  positional: tuple[Any, ...] = ()) -> tuple[Any, str | None]:
    """Call the first available duck-typed method with only accepted kwargs."""
    fn = None
    for name in names:
        candidate = getattr(obj, name, None)
        if callable(candidate):
            fn = candidate
            break
    if fn is None:
        return None, "method_unavailable"
    try:
        signature = inspect.signature(fn)
    except (TypeError, ValueError):
        return None, "signature_unavailable"
    accepts_extra = any(
        parameter.kind is inspect.Parameter.VAR_KEYWORD
        for parameter in signature.parameters.values()
    )
    kwargs = {
        key: value for key, value in payload.items()
        if accepts_extra or key in signature.parameters
    }
    missing = [
        parameter.name for parameter in signature.parameters.values()
        if parameter.default is inspect.Parameter.empty
        and parameter.kind in (
            inspect.Parameter.POSITIONAL_OR_KEYWORD, inspect.Parameter.KEYWORD_ONLY
        )
        and parameter.name not in kwargs
    ]
    if missing:
        if not positional or len(missing) > len(positional):
            return None, "signature_mismatch"
        kwargs.update(zip(missing, positional))
    try:
        result = fn(**kwargs)
        if inspect.isawaitable(result):
            result = await result
        return result, None
    except Exception as exc:  # noqa: BLE001 - surface an explicit reason only
        return None, type(exc).__name__


def _safe_value(value: Any, depth: int = 0) -> Any:
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str):
        return value[:256]
    if depth > 2:
        return None
    if isinstance(value, Mapping):
        return {
            str(key)[:64]: _safe_value(item, depth + 1)
            for key, item in list(value.items())[:16]
        }
    if isinstance(value, (list, tuple, set)):
        return [_safe_value(item, depth + 1) for item in list(value)[:16]]
    return str(value)[:256]


def _record_dict(value: Any) -> dict[str, Any] | None:
    """Normalize one record without exposing raw references or paths."""
    if isinstance(value, Mapping):
        raw = dict(value)
    elif hasattr(value, "model_dump"):
        raw = value.model_dump(mode="json")
    elif hasattr(value, "to_dict"):
        raw = value.to_dict()
    elif hasattr(value, "__dict__"):
        raw = {key: getattr(value, key) for key in _RECORD_KEYS}
    else:
        return None
    # `raw_ref` / `path` can be a process-local filesystem path. It is never
    # copied into durable or API records.
    return {
        key: _safe_value(raw.get(key))
        for key in _RECORD_KEYS
        if key in raw and key not in {"raw_ref", "path", "file_path"}
    }


def _record_list(result: Any) -> list[dict[str, Any]]:
    if result is None:
        return []
    if isinstance(result, (list, tuple)) and result and all(
        isinstance(item, Mapping) and "canonical_entity" in item
        for item in list(result)[:MAX_DURABLE_ITEMS * 2]
    ):
        normalized = [
            _normalize_durable_row(item)
            for item in result[:MAX_DURABLE_ITEMS * 2]
        ]
        return [record for record in normalized if record is not None]
    if isinstance(result, Mapping):
        for key in ("items", "observations", "records", "history", "results"):
            value = result.get(key)
            if isinstance(value, (list, tuple)):
                return [record for record in
                        (_record_dict(item) for item in value[:MAX_DURABLE_ITEMS * 2])
                        if record is not None]
        record = _record_dict(result)
        return [record] if record else []
    if isinstance(result, (list, tuple)):
        return [record for record in
                (_record_dict(item) for item in result[:MAX_DURABLE_ITEMS * 2])
                if record is not None]
    return []


def _opaque_id(result: Any) -> str | None:
    if isinstance(result, Mapping):
        for key in ("artifact_id", "observation_id", "condition_id", "occurrence_id", "id", "key", "record_id"):
            value = result.get(key)
            if isinstance(value, (str, int)) and str(value).strip():
                return str(value).strip()[:128]
        return None
    for name in ("artifact_id", "observation_id", "condition_id", "occurrence_id", "id", "key"):
        value = getattr(result, name, None)
        if isinstance(value, (str, int)) and str(value).strip():
            return str(value).strip()[:128]
    if isinstance(result, str) and result.strip():
        return result.strip()[:128]
    return None


def _normalize_durable_row(row: Mapping[str, Any]) -> dict[str, Any] | None:
    """Translate a DurableEvidenceStore row into the normalized record shape.

    Durable rows store the caller's normalized payload plus explicit identity
    columns. No value is invented: a missing timestamp or lineage stays absent.
    """
    if not isinstance(row, Mapping) or "canonical_entity" not in row:
        return None
    payload = row.get("payload") if isinstance(row.get("payload"), Mapping) else {}
    normalized = (
        payload.get("normalized")
        if isinstance(payload.get("normalized"), Mapping)
        else {}
    )
    merged: dict[str, Any] = {**normalized, **payload}
    provenance = row.get("provenance")
    lineage = provenance if isinstance(provenance, Mapping) else {}
    observed_known = normalized.get("source_observed_at_known")
    if observed_known is False:
        resolved_observed_at = None
    else:
        resolved_observed_at = normalized.get("observed_at") or row.get("source_observed_at")
    resolved_provenance = lineage.get("provenance") or normalized.get("provenance") or payload.get("provenance")
    resolved_provider_id = (
        lineage.get("provider_id")
        or normalized.get("provider_id")
        or payload.get("provider_id")
        or row.get("source")
    )
    resolved_status = normalized.get("status") or payload.get("status") or row.get("lifecycle_status")
    merged.update({
        "observation_id": row.get("id"),
        "domain": normalized.get("domain") or row.get("canonical_entity"),
        "canonical_entity": row.get("canonical_entity"),
        "evidence_type": row.get("observation_type"),
        "investigation_id": row.get("investigation_id"),
        "observed_at": resolved_observed_at,
        "collected_at": normalized.get("collected_at") or row.get("collected_at"),
        "fingerprint": row.get("content_fingerprint"),
        "tenant_id": row.get("organization_id"),
        "source": row.get("source"),
        "provider_id": resolved_provider_id,
        "upstream_source": normalized.get("upstream_source") or payload.get("upstream_source") or row.get("source"),
        "source_record_id": row.get("source_record_id"),
        "status": resolved_status,
        "provenance": resolved_provenance,
        "data_provenance": normalized.get("data_provenance") or resolved_provenance or "unknown",
        "license_ref": lineage.get("license_ref") or normalized.get("license_ref") or payload.get("license_ref"),
        "attribution": lineage.get("attribution") or normalized.get("attribution") or payload.get("attribution"),
        "data_use_restrictions": row.get("restrictions") or normalized.get("data_use_restrictions") or [],
        "comparison_fields": payload.get("comparison_fields") or {},
        "comparison_kind": payload.get("comparison_kind"),
        "comparison_parameters": normalized.get("comparison_parameters") or payload.get("comparison_parameters") or {},
        "uncertainty": normalized.get("uncertainty") or payload.get("uncertainty") or [],
        "schema_version": row.get("schema_version"),
    })
    return _record_dict(merged)


def _content_fingerprint(record: Mapping[str, Any]) -> str | None:
    """64-hex content fingerprint required by the durable identity contract.

    A 32-hex normalized observation fingerprint is re-hashed deterministically;
    this is a derivation of an existing identifier, never a new observation.
    """
    raw = str(record.get("fingerprint") or record.get("observation_id") or "").strip()
    if not raw:
        return None
    if len(raw) == 64 and all(char in "0123456789abcdef" for char in raw.lower()):
        return raw.lower()
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


_KIND_BY_TYPE = {
    "DNS_A": "dns", "DNS_AAAA": "dns", "DNS_MX": "dns", "DNS_NS": "dns",
    "RDAP_REGISTRATION": "rdap", "CERTIFICATE_OBSERVATION": "tls",
    "VISUAL_ANALYSIS": "visual", "IP_INFRASTRUCTURE": "infrastructure",
    "WEBSITE_INSPECTION": "behavioral",
}


def _comparison_normalized(record: Mapping[str, Any]) -> Mapping[str, Any]:
    """Read the stored normalized observation from a durable history row.

    Comparison metadata lives in the immutable payload, not in the compact
    history projection. Failing to unwrap it makes a comparable observation
    look unsupported.
    """
    payload = record.get("payload")
    if isinstance(payload, str):
        try:
            payload = json.loads(payload)
        except (TypeError, ValueError):
            return {}
    if isinstance(payload, Mapping):
        normalized = payload.get("normalized")
        if isinstance(normalized, Mapping):
            return normalized
        return payload
    return {}


def _comparison_kind(record: Mapping[str, Any]) -> str | None:
    normalized = _comparison_normalized(record)
    explicit = str(
        record.get("comparison_kind") or normalized.get("comparison_kind") or ""
    ).strip().lower()
    if explicit:
        return explicit if ChangeEngine is None or explicit in ChangeEngine.KINDS else None
    evidence_type = record.get("evidence_type") or normalized.get("evidence_type")
    return _KIND_BY_TYPE.get(str(evidence_type or "").upper())


def _comparison_mapping(record: Mapping[str, Any], kind: str) -> dict[str, Any] | None:
    """Build the field-level mapping consumed by the temporal ChangeEngine."""
    if wrap_value is None:
        return None
    normalized = _comparison_normalized(record)
    fields = record.get("comparison_fields") or normalized.get("comparison_fields")
    if not isinstance(fields, Mapping) or not fields:
        return None
    at = (
        record.get("source_observed_at") or normalized.get("source_observed_at")
        or record.get("observed_at") or normalized.get("observed_at")
        or record.get("collected_at") or normalized.get("collected_at")
    )
    if not at:
        return None
    values: dict[str, Any] = {}
    for name, value in dict(fields).items():
        values[str(name)[:64]] = wrap_value(
            _safe_value(value), observed_at=at,
            sources=[str(record.get("source") or record.get("provider_id") or "unknown")[:128]],
            status=record.get("status") or "OBSERVED",
        )
    if not values:
        return None
    mapping: dict[str, Any] = {
        "entity_key": str(record.get("canonical_entity") or record.get("domain") or "")[:253],
        "observation_id": str(record.get("observation_id") or "")[:128],
        "observed_at": at,
        "sources": [str(record.get("source") or record.get("provider_id") or "unknown")[:128]],
        "method": str(record.get("transform_id") or "durable-observation")[:128],
        "version": str(record.get("schema_version") or "1")[:32],
        "values": values,
    }
    artifact = record.get("artifact_metadata")
    if isinstance(artifact, Mapping):
        mapping["artifact"] = {
            "sha256": artifact.get("sha256"),
            "available": artifact.get("available", False),
        }
    reference = record.get("reference")
    if isinstance(reference, Mapping):
        mapping["reference"] = reference
    if record.get("permission"):
        mapping["permission"] = record["permission"]
    return mapping


def _comparison_result_dict(result: Any) -> dict[str, Any]:
    if result is None:
        return {}
    if isinstance(result, Mapping):
        return dict(result)
    if hasattr(result, "model_dump"):
        return result.model_dump(mode="json")
    if hasattr(result, "__dict__"):
        value = asdict(result) if hasattr(result, "__dataclass_fields__") else dict(result.__dict__)
        return {
            key: (item.value if hasattr(item, "value") else _safe_value(item))
            for key, item in value.items()
        }
    return {}


async def _engine_comparison(
    engine, *, prior: list[dict[str, Any]], current: list[dict[str, Any]],
    lineage: dict[str, Any], temporal: dict[str, Any],
) -> dict[str, Any]:
    """Pure change detection over explicit durable field values only."""
    if engine is None:
        return {"available": False, "reason": "change_engine_unavailable", "changes": []}
    grouped: dict[str, list[dict[str, Any]]] = {}
    for record in list(prior) + list(current):
        kind = _comparison_kind(record)
        if kind is not None:
            grouped.setdefault(kind, []).append(record)
    if not grouped:
        return {"available": False, "reason": "no_comparable_observation_kind", "changes": []}
    changes: list[dict[str, Any]] = []
    compared: list[str] = []
    for kind, records in sorted(grouped.items()):
        newest = _ordered(records)[-1]
        oldest = _ordered(records)[0]
        before = _comparison_mapping(oldest, kind)
        after = _comparison_mapping(newest, kind)
        if before is None or after is None:
            continue
        try:
            result = engine.compare(before, after, kind=kind)
            if inspect.isawaitable(result):
                result = await result
        except Exception as exc:  # noqa: BLE001 - surface an explicit reason
            return {"available": False, "reason": f"comparison_failed:{type(exc).__name__}",
                    "changes": []}
        compared.append(kind)
        for item in list(result or [])[:MAX_DURABLE_ITEMS]:
            change = _comparison_result_dict(item)
            if change:
                changes.append(change)
    return {
        "available": bool(compared),
        "reason": "comparison_computed" if compared else "no_comparable_fields",
        "changes": changes[:MAX_DURABLE_ITEMS],
        "kinds": compared[:MAX_DURABLE_ITEMS],
        "lineage": lineage,
        "temporal": temporal,
    }


def _decision_reason(decision: EnforcementDecision) -> str:
    value = getattr(decision.reason_code, "value", decision.reason_code)
    return str(value)[:64]


def _is_customer_facing(runtime_mode: Any) -> bool:
    mode = classify_runtime(runtime_mode)
    return mode is None or mode in (RuntimeMode.STAGING, RuntimeMode.COMMERCIAL_PRODUCTION)


def _operation_allowed(
    record: Mapping[str, Any], operation: DownstreamOperation, *,
    runtime_mode: Any = None, tenant_id: str | None = None,
) -> tuple[bool, str]:
    """All durable sinks: distinct, independently checked provider rights."""
    texts = [
        str(record.get(key) or "").lower()
        for key in ("provider_id", "source_id", "license_ref", "upstream_source",
                    "source", "attribution")
    ]
    joined = " ".join(texts)
    blocked = {name for name in _DURABLE_BLOCKED_PROVIDERS if name in joined}
    if blocked:
        return False, "provider_blocked:" + ",".join(sorted(blocked))
    if _is_customer_facing(runtime_mode):
        customer_blocked = {
            name for name in _CUSTOMER_FACING_BLOCKED if name in joined
        }
        if customer_blocked:
            return False, "runtime_mode_denied:" + ",".join(sorted(customer_blocked))
    restrictions = {
        str(value).strip().upper()[:64]
        for value in (record.get("data_use_restrictions") or ())
        if str(value).strip()
    }
    if restrictions & _EXPERIMENTAL_DATASET_TOKENS:
        return False, "experimental_dataset_not_durable"
    if str(record.get("provenance") or "").upper() in {
        "GENERATED_HYPOTHESIS", "SYNTHETIC_DISPLAY"
    }:
        return False, "experimental_dataset_not_durable"
    decision = enforce_sink(
        record, operation, runtime_mode=runtime_mode, tenant_id=tenant_id
    )
    return decision.allow, _decision_reason(decision)


def _reference_permission(
    record: Mapping[str, Any], operation: DownstreamOperation, *,
    runtime_mode: Any = None, tenant_id: str | None = None,
) -> tuple[bool, str]:
    """Provider policy plus explicit permission, checked at every reference sink."""
    provenance = record.get("provenance")
    nested = provenance if isinstance(provenance, Mapping) else {}
    effective = dict(record)
    for key in ("provider_id", "source_id", "license_ref", "upstream_source",
                "source", "attribution", "permission"):
        if not effective.get(key) and nested.get(key):
            effective[key] = nested[key]
    allowed, reason = _operation_allowed(
        effective, operation, runtime_mode=runtime_mode, tenant_id=tenant_id
    )
    if not allowed:
        return False, reason
    permissions = [
        str(effective.get("permission") or "").strip().upper(),
        str(nested.get("permission") or "").strip().upper(),
    ]
    if any(value in _REFERENCE_DENIED_PERMISSIONS for value in permissions):
        return False, "permission_denied"
    return True, "allowed"


def _reference_metadata(
    *, source: Any, permission: Any, restrictions: Any = (), **extra: Any
) -> dict[str, Any]:
    value: dict[str, Any] = {
        "source": str(source or "")[:128],
        "permission": str(permission or "")[:128],
        "data_use_restrictions": [
            str(item).strip().upper()[:64]
            for item in list(restrictions or [])[:16]
            if str(item).strip()
        ],
    }
    value.update(extra)
    return value


def _version_label(value: Any) -> str:
    if isinstance(value, str):
        return value.strip()[:8]
    try:
        return f"V{int(value)}"
    except (TypeError, ValueError):
        return str(value or "")[:8]


def _version_number(label: str) -> int:
    try:
        return max(1, int(str(label).upper().lstrip("V")))
    except (TypeError, ValueError):
        return 1


def _reference_identity(record: Mapping[str, Any]) -> dict[str, Any]:
    """Exact, path-free identity of the reference used by a comparison."""
    assets = record.get("asset_hashes")
    return {
        "brand": str(record.get("brand") or "")[:120],
        "reference_id": str(record.get("reference_id") or "")[:128],
        "version": _version_label(record.get("version") or "V1"),
        "asset_hashes": {
            str(key)[:128]: str(value)[:128]
            for key, value in dict(assets).items()
        } if isinstance(assets, Mapping) else {},
    }


def _comparison_dict(result: Any) -> dict[str, Any]:
    value = _record_dict(result)
    if value is None:
        return {"available": False, "reason": "comparison_result_unreadable"}
    changes = value.get("changes") or value.get("observations") or []
    if not isinstance(changes, (list, tuple)):
        changes = []
    value["changes"] = [
        change for change in (_record_dict(item) for item in changes[:MAX_DURABLE_ITEMS])
        if change is not None
    ]
    value["available"] = bool(value.get("available", True))
    value.setdefault("reason", "comparison_computed" if value["available"] else "comparison_unavailable")
    return value


async def prepare_durable_evidence(
    manager,
    *,
    organization_id: Any,
    investigation_id: str,
    entity: str,
    records: Iterable[Any] = (),
    artifacts: Iterable[Mapping[str, Any]] = (),
    reference: Mapping[str, Any] | None = None,
    store=None,
    artifacts_storage=None,
    engine=None,
    runtime_mode: Any = None,
    tenant_id: str | None = None,
    limit: int = MAX_DURABLE_ITEMS,
) -> DurableOutcome:
    """Normalize -> policy -> durable writes -> versioned observation -> compare.

    Collection alone never grants a durable sink. Existing assessment/scoring
    is untouched; a missing component or permission yields an explicit
    unavailable/denied outcome with no fabricated evidence.
    """
    active_store, active_artifacts, active_engine = durable_components(
        manager, store=store, artifacts_storage=artifacts_storage, engine=engine
    )
    if active_store is None:
        return DurableOutcome(False, "durable_store_unavailable")
    cap = max(1, min(int(limit), MAX_DURABLE_ITEMS))
    tenant = tenant_id or str(organization_id)
    safe_records: list[dict[str, Any]] = []
    denied: list[dict[str, Any]] = []
    for raw in list(records)[:cap * 2]:
        record = _record_dict(raw)
        if record is None:
            continue
        record.setdefault("tenant_id", tenant)
        if not (record.get("observation_id") or record.get("fingerprint")):
            denied.append({"reason": "missing_observation_identity"})
            continue
        temp_ok, temp_reason = _operation_allowed(
            record, DownstreamOperation.IN_MEMORY_CACHE,
            runtime_mode=runtime_mode, tenant_id=tenant,
        )
        if not temp_ok:
            denied.append({
                "observation_id": record.get("observation_id"),
                "reason": temp_reason,
                "operation": DownstreamOperation.IN_MEMORY_CACHE.value,
            })
            continue
        allowed, reason = _operation_allowed(
            record, DownstreamOperation.POSTGRES_PERSISTENCE,
            runtime_mode=runtime_mode, tenant_id=tenant,
        )
        if not allowed:
            denied.append({
                "observation_id": record.get("observation_id"),
                "provider_id": record.get("provider_id"),
                "reason": reason,
                "operation": DownstreamOperation.PERSISTENT_CACHE.value,
            })
            continue
        safe_records.append(record)
        if len(safe_records) >= cap:
            break

    prior_result, prior_error = await _invoke(active_store, _HISTORY_METHODS, {
        "tenant_id": tenant, "entity_key": entity, "entity": entity,
        "domain": entity, "entity_type": "domain", "limit": cap, "offset": 0,
    })
    prior_records = _record_list(prior_result)
    temporal = temporal_index(safe_records, prior=prior_records)
    lineage = derived_lineage(safe_records + prior_records)

    # The exact reference identity used by the visual comparison is attached to
    # each observation before it is written. A later registry change can never
    # rewrite this recorded version.
    reference_view: dict[str, Any] | None = None
    if reference is not None:
        candidate = _reference_identity(reference)
        reference_ok, reference_reason = _reference_permission(
            _reference_metadata(
                source=reference.get("source"),
                permission=reference.get("permission"),
                restrictions=reference.get("data_use_restrictions") or (),
                **candidate,
            ),
            operation=DownstreamOperation.POSTGRES_PERSISTENCE,
            runtime_mode=runtime_mode, tenant_id=tenant,
        )
        if reference_ok:
            reference_view = candidate
            for record in safe_records:
                record["reference"] = reference_view
        else:
            denied.append({"reason": reference_reason,
                           "operation": "put_reference_version"})

    observation_ids: list[str] = []
    accepted = 0
    for record in safe_records:
        fingerprint = _content_fingerprint(record)
        explicit_observed_at = (
            record.get("source_observed_at") or record.get("observed_at")
        )
        observed_at = explicit_observed_at or record.get("collected_at")
        if not fingerprint or not observed_at:
            denied.append({
                "observation_id": record.get("observation_id"),
                "reason": "missing_identity_or_source_time",
                "operation": "put_observation",
            })
            continue
        stored_normalized = dict(record)
        if not explicit_observed_at:
            stored_normalized["source_observed_at_known"] = False
            stored_normalized["observed_at"] = None
        else:
            stored_normalized["source_observed_at_known"] = True
        source = str(record.get("source") or record.get("provider_id") or "local")
        payload = {
            "normalized": stored_normalized,
            "comparison_fields": record.get("comparison_fields") or {},
            "comparison_kind": record.get("comparison_kind"),
        }
        proof: dict[str, Any] = {
            "provider_id": record.get("provider_id"),
            "license_ref": record.get("license_ref"),
            "attribution": record.get("attribution"),
            "provenance": record.get("provenance"),
        }
        result, error = await _invoke(active_store, _OBSERVATION_WRITE_METHODS, {
            "tenant_id": tenant, "investigation_id": str(investigation_id),
            "canonical_entity": entity, "source": source[:128],
            "source_record_id": str(
                record.get("source_record_id") or record.get("observation_id") or fingerprint
            )[:255],
            "content_fingerprint": fingerprint,
            "source_observed_at": observed_at,
            "scope": str(record.get("entity_scope") or "entity")[:64],
            "observation_type": str(record.get("evidence_type") or "unknown")[:128],
            "collected_at": record.get("collected_at"),
            "ingested_at": datetime.now(timezone.utc).isoformat(),
            "payload": payload,
            "freshness": {"state": record.get("freshness"),
                          "observed_at": observed_at,
                          "expires_at": record.get("expires_at")},
            "outcome": {"collection_outcome": record.get("collection_outcome"),
                        "status": record.get("status")},
            "provenance": proof,
            "restrictions": [
                str(value)[:64] for value in (record.get("data_use_restrictions") or ())[:16]
            ],
            "artifact_refs": record.get("artifact_refs") or [],
            "uncertainty": {"values": record.get("uncertainty") or []},
            "schema_version": str(record.get("schema_version") or "1")[:32],
            "transformation_version": str(record.get("transformation_version") or "1")[:32],
            "algorithm_version": str(record.get("algorithm_version") or "1")[:32],
            "reference_version": str(
                (reference_view or {}).get("version") or record.get("reference_version") or "1"
            )[:32],
        })
        if error is None:
            accepted += 1
            identifier = _opaque_id(result)
            if identifier:
                observation_ids.append(identifier)
        else:
            denied.append({
                "observation_id": record.get("observation_id"), "reason": error,
                "operation": "put_observation",
            })

    artifact_ids: list[str] = []
    for item in list(artifacts)[:cap]:
        metadata = _record_dict(item) or {}
        temp_ok, temp_reason = _reference_permission(
            metadata, DownstreamOperation.IN_MEMORY_CACHE,
            runtime_mode=runtime_mode, tenant_id=tenant,
        )
        if not temp_ok:
            denied.append({"artifact_id": metadata.get("artifact_id"),
                           "reason": temp_reason,
                           "operation": DownstreamOperation.IN_MEMORY_CACHE.value})
            continue
        allowed, reason = _reference_permission(
            metadata, DownstreamOperation.PERSISTENT_CACHE,
            runtime_mode=runtime_mode, tenant_id=tenant,
        )
        if not allowed:
            denied.append({"artifact_id": metadata.get("artifact_id"), "reason": reason})
            continue
        content = item.get("data") if isinstance(item, Mapping) else None
        # A process-local screenshot reference has no durable bytes. It is never
        # read from its path or represented as a stored artifact.
        if not isinstance(content, (bytes, bytearray)) or len(content) > MAX_DURABLE_BYTES:
            denied.append({
                "artifact_id": metadata.get("artifact_id"),
                "reason": "artifact_bytes_not_durable", "operation": "put_artifact",
            })
            continue
        stored_artifact, error = await _invoke(active_store, _ARTIFACT_WRITE_METHODS, {
            "tenant_id": tenant, "data": bytes(content),
            "media_type": str(metadata.get("content_type") or "application/octet-stream")[:128],
            "purpose": str(metadata.get("purpose") or "evidence")[:64],
            "provenance": {
                "provider_id": metadata.get("provider_id"),
                "license_ref": metadata.get("license_ref"),
            },
            "restrictions": [
                str(value)[:64] for value in (metadata.get("data_use_restrictions") or ())[:16]
            ],
        })
        if error is None:
            identifier = _opaque_id(stored_artifact)
            if identifier:
                artifact_ids.append(identifier)
        else:
            denied.append({
                "artifact_id": metadata.get("artifact_id"), "reason": error,
                "operation": "put_artifact",
            })

    comparable = [record for record in safe_records if _comparable(record)]
    derived_ok, derived_reason = True, "allowed"
    for record in comparable:
        derived_ok, derived_reason = _operation_allowed(
            record, DownstreamOperation.DERIVED_INTELLIGENCE,
            runtime_mode=runtime_mode, tenant_id=tenant,
        )
        if not derived_ok:
            break
    if not derived_ok:
        comparison: dict[str, Any] = {
            "available": False, "reason": derived_reason, "changes": [],
            "lineage": lineage, "temporal": temporal,
        }
    else:
        comparison = await _engine_comparison(
            active_engine, prior=prior_records, current=comparable,
            lineage=lineage, temporal=temporal,
        )
    if reference_view is not None:
        comparison["reference"] = reference_view

    if reference_view is not None:
        reference = dict(reference)
        profile_tenant = str(reference.get("tenant_id") or "")
        if profile_tenant and profile_tenant != str(organization_id):
            denied.append({"reason": "reference_tenant_mismatch",
                           "operation": "put_reference_version"})
        else:
            profile_id, error = await _invoke(active_store, ("put_reference_profile",), {
                "tenant_id": tenant, "brand": str(reference.get("brand") or "")[:120],
                "source": str(reference.get("source") or "")[:128],
                "permission": str(reference.get("permission") or "")[:128],
                "created_by": reference.get("created_by"),
                "asset_metadata": {"version": str(reference.get("version") or "")[:32]},
                "restrictions": [
                    str(value)[:64] for value in (reference.get("data_use_restrictions") or ())[:16]
                ],
            })
            if error is not None:
                denied.append({"reason": error, "operation": "put_reference_profile"})
            else:
                _, error = await _invoke(active_store, ("put_reference_version",), {
                    "tenant_id": tenant,
                    "profile_id": _opaque_id(profile_id) or str(reference.get("reference_id") or "")[:128],
                    "source": str(reference.get("source") or "")[:128],
                    "permission": str(reference.get("permission") or "")[:128],
                    "asset_metadata": {
                        "version": reference_view["version"],
                        "asset_hashes": dict(reference_view["asset_hashes"]),
                    },
                    "artifact_refs": list(reference.get("asset_ids") or [])[:8],
                    "version": _version_number(reference_view["version"]),
                    "created_by": reference.get("created_by"),
                    "brand": str(reference.get("brand") or "")[:120],
                })
                if error is not None:
                    denied.append({"reason": error, "operation": "put_reference_version"})

    reason = "durable_evidence_recorded" if (accepted or artifact_ids) else (
        "no_permitted_evidence" if denied else "no_evidence_collected"
    )
    if prior_error is not None:
        reason += ";history_unavailable"
    outcome = DurableOutcome(
        available=True, reason=reason, accepted_observations=accepted,
        observation_ids=tuple(observation_ids[:cap]),
        artifact_ids=tuple(artifact_ids[:cap]), denied=tuple(denied[:cap]),
        temporal=temporal, lineage=lineage, comparison=comparison,
        reference=reference_view,
    )
    # Investigation index: a tenant-scoped lookup key carrying the outcome for
    # the API. It is metadata, not a new evidence claim, and is idempotent.
    index_key = str(investigation_id)
    await _invoke(active_store, _OBSERVATION_WRITE_METHODS, {
        "tenant_id": tenant, "investigation_id": index_key,
        "canonical_entity": index_key, "source": "investigation-index",
        "source_record_id": index_key,
        "content_fingerprint": hashlib.sha256(index_key.encode("utf-8")).hexdigest(),
        "source_observed_at": datetime.now(timezone.utc).isoformat(),
        "observation_type": "INVESTIGATION_INDEX",
        "payload": {"investigation_id": index_key, "entity": entity,
                    "observation_count": accepted,
                    "durable_evidence": outcome.to_dict()},
    })
    return outcome


def _comparable(record: Mapping[str, Any]) -> bool:
    """Legacy/incomplete records are not reclassified as comparable."""
    return bool(
        record.get("fingerprint") or record.get("observation_id")
    ) and bool(record.get("collected_at") or record.get("observed_at"))


def _history_item(record: Mapping[str, Any]) -> dict[str, Any]:
    view = observation_temporal_view(record)
    resolved_prov = record.get("data_provenance") or record.get("provenance") or "unknown"
    return {
        "observation_id": str(record.get("observation_id") or record.get("fingerprint") or "")[:128],
        "domain": record.get("domain"),
        "entity_type": str(record.get("entity_type") or "domain")[:64],
        "evidence_type": str(record.get("evidence_type") or "UNKNOWN")[:64],
        "investigation_id": record.get("investigation_id"),
        "observed_at": view["source_observed_at"],
        "collected_at": view["collected_at"],
        "source_reported_first_seen_at": view["source_reported_first_seen_at"],
        "source_reported_last_seen_at": view["source_reported_last_seen_at"],
        "registration_created_at": view["registration_created_at"],
        "certificate_issuance_at": view["certificate_issuance_at"],
        "provenance": record.get("provenance"),
        "data_provenance": resolved_prov,
        # Non-secret provenance metadata is preserved so downstream AI policy
        # can distinguish synthetic/fixture observations from collected ones.
        "provider_id": record.get("provider_id"),
        "upstream_source": record.get("upstream_source"),
        "source": record.get("source") or record.get("provider_id"),
        "value": record.get("value"),
        "freshness": record.get("freshness"),
        "observation_freshness": record.get("observation_freshness") or record.get("freshness"),
        "collection_outcome": record.get("collection_outcome"),
        "polarity": record.get("polarity"),
        "comparison_parameters": dict(record.get("comparison_parameters") or {})
        if isinstance(record.get("comparison_parameters"), Mapping)
        else {},
        "uncertainty": [
            str(u)[:128] for u in (record.get("uncertainty") or ())[:8]
        ],
        "license_ref": record.get("license_ref"),
        "attribution": record.get("attribution"),
        "data_use_restrictions": [
            str(value)[:64] for value in (record.get("data_use_restrictions") or ())[:8]
        ],
        "status": record.get("status"),
        "fingerprint": record.get("fingerprint"),
    }


def _ordered(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return sorted(
        records,
        key=lambda item: (
            str(item.get("collected_at") or item.get("observed_at") or ""),
            str(item.get("observation_id") or item.get("fingerprint") or ""),
        ),
    )


def _paginated(items: list[dict[str, Any]], limit: int, offset: int) -> tuple[list[dict[str, Any]], int | None]:
    cap = max(1, min(int(limit), MAX_DURABLE_ITEMS))
    start = max(0, int(offset))
    page = items[start:start + cap]
    return page, start + cap if len(items) > start + cap else None


async def entity_observation_history(
    manager, *, organization_id: Any, entity_type: str, entity: str,
    evidence_type: str | None = None, limit: int = 20, offset: int = 0,
    store=None, tenant_id: str | None = None,
) -> dict[str, Any]:
    """Bounded, stable, tenant-scoped entity observation history."""
    active_store, _, _ = durable_components(manager, store=store)
    if active_store is None:
        return {"items": [], "available": False,
                "reason": "durable_store_unavailable", "next_offset": None}
    tenant = tenant_id or str(organization_id)
    result, error = await _invoke(active_store, _HISTORY_METHODS, {
        "tenant_id": tenant, "entity_key": entity,
        "entity": entity, "domain": entity, "entity_type": entity_type,
        "evidence_type": evidence_type, "limit": MAX_DURABLE_ITEMS * 2,
        "offset": 0,
    })
    if error is not None:
        return {"items": [], "available": False, "reason": error, "next_offset": None}
    records = _record_list(result)
    if evidence_type:
        records = [record for record in records
                   if str(record.get("evidence_type") or "").upper()
                   == evidence_type.upper()]
    # No cross-tenant correlation: a mismatched tenant marker is discarded.
    records = [record for record in records
               if not record.get("tenant_id")
               or str(record["tenant_id"]) == tenant]
    page, next_offset = _paginated(
        [_history_item(record) for record in _ordered(records)], limit, offset
    )
    return {"items": page[:MAX_DURABLE_ITEMS], "available": True,
            "reason": "history_available", "next_offset": next_offset}


async def verify_investigations(
    db, *, organization_id: Any, investigation_ids: Iterable[Any]
) -> bool:
    """Both investigations must belong to the requesting organization."""
    targets = {str(value) for value in investigation_ids if str(value)}
    if not targets or len(targets) > 2:
        return False
    from sqlalchemy import select
    from db.models import Scan, UrlInspection

    found: set[str] = set()
    for model in (Scan, UrlInspection):
        rows = (await db.execute(
            select(model.id).where(
                model.id.in_([value for value in targets if _is_uuid(value)]),
                model.organization_id == organization_id,
            )
        )).scalars().all()
        found.update(str(row) for row in rows)
    return targets.issubset(found)


def _is_uuid(value: Any) -> bool:
    try:
        uuid.UUID(str(value))
        return True
    except (ValueError, AttributeError, TypeError):
        return False


async def investigation_history(
    manager, *, organization_id: Any, db, limit: int = 20, offset: int = 0,
    store=None, tenant_id: str | None = None,
) -> dict[str, Any]:
    active_store, _, _ = durable_components(manager, store=store)
    if active_store is None:
        return {"items": [], "available": False,
                "reason": "durable_store_unavailable", "next_offset": None}
    tenant = tenant_id or str(organization_id)
    # Authoritative investigation list comes from the organization's own rows;
    # durable index rows only enrich observation counts. No cross-tenant lookup.
    from sqlalchemy import select
    from db.models import Scan, UrlInspection

    cap = max(1, min(int(limit), MAX_DURABLE_ITEMS))
    start = max(0, int(offset))
    rows = []
    for model, kind in ((Scan, "scan"), (UrlInspection, "url_inspection")):
        for row in (await db.execute(
            select(model.id, model.created_at, model.status)
            .where(model.organization_id == organization_id)
            .order_by(model.created_at.desc(), model.id)
            .limit(start + cap + 1)
        )).all():
            rows.append((kind, row))
    rows.sort(key=lambda item: (
        str(item[1].created_at or ""), str(item[1].id)
    ), reverse=True)
    selected = rows[start:start + cap]
    items: list[dict[str, Any]] = []
    for kind, row in selected:
        investigation_id = str(row.id)
        count = None
        index_result, error = await _invoke(active_store, _HISTORY_METHODS, {
            "tenant_id": tenant, "entity_key": investigation_id,
            "limit": 1, "offset": 0,
        })
        if error is None:
            for record in _record_list(index_result):
                if str(record.get("investigation_id") or "") == investigation_id:
                    count = record.get("observation_count")
                    break
        items.append({
            "investigation_id": investigation_id,
            "entity_type": "scan" if kind == "scan" else "url",
            "investigation_type": kind,
            "status": row.status,
            "created_at": str(row.created_at) if row.created_at else None,
            "observation_count": count,
            "available": True,
        })
    next_offset = start + cap if len(rows) > start + cap else None
    return {"items": items[:MAX_DURABLE_ITEMS], "available": True,
            "reason": "history_available", "next_offset": next_offset}


async def investigation_evidence_status(
    manager, *, organization_id: Any, db, investigation_id: str,
    store=None, tenant_id: str | None = None,
) -> dict[str, Any]:
    """Read back the explicit durable outcome of one authorized investigation."""
    base = {"available": False, "reason": "durable_evidence_unavailable",
            "accepted_observations": 0, "observation_ids": [], "artifact_ids": [],
            "denied": [], "temporal": {}, "lineage": {}, "comparison": None}
    investigation_id = str(investigation_id)
    if not await verify_investigations(
        db, organization_id=organization_id, investigation_ids=(investigation_id,)
    ):
        return {**base, "reason": "investigation_not_authorized"}
    active_store, _, _ = durable_components(manager, store=store)
    if active_store is None:
        return base
    tenant = tenant_id or str(organization_id)
    result, error = await _invoke(active_store, _HISTORY_METHODS, {
        "tenant_id": tenant, "entity_key": investigation_id, "limit": 1, "offset": 0,
    })
    if error is not None:
        return {**base, "reason": error}
    rows = result if isinstance(result, (list, tuple)) else []
    for row in rows:
        if not isinstance(row, Mapping) or str(row.get("investigation_id") or "") != investigation_id:
            continue
        if row.get("organization_id") and str(row["organization_id"]) != tenant:
            continue
        stored = row.get("payload")
        if not isinstance(stored, Mapping) or not isinstance(
            stored.get("durable_evidence"), Mapping
        ):
            return {**base, "reason": "durable_evidence_not_recorded"}
        outcome = dict(stored["durable_evidence"])
        return {**base, **outcome}
    return base


async def compare_investigations(
    manager, *, organization_id: Any, db, investigation_a: str,
    investigation_b: str, store=None, engine=None,
    runtime_mode: Any = None, tenant_id: str | None = None,
) -> dict[str, Any]:
    """Compare only two authorized investigations of the same organization."""
    tenant = tenant_id or str(organization_id)
    left, right = sorted([str(investigation_a), str(investigation_b)])
    base = {"investigation_a": left, "investigation_b": right, "available": False,
            "reason": "comparison_unavailable", "changes": []}
    if left == right:
        return {**base, "reason": "identical_investigations"}
    if not await verify_investigations(
        db, organization_id=organization_id, investigation_ids=(left, right)
    ):
        return {**base, "reason": "investigation_not_authorized"}
    active_store, _, active_engine = durable_components(
        manager, store=store, engine=engine
    )
    if active_store is None or active_engine is None:
        return {**base, "reason": "comparison_components_unavailable"}
    histories: list[list[dict[str, Any]]] = []
    for investigation_id in (left, right):
        index_result, error = await _invoke(active_store, _INVESTIGATION_METHODS, {
            "tenant_id": tenant, "investigation_id": investigation_id,
            "entity_key": investigation_id,
            "limit": MAX_DURABLE_ITEMS, "offset": 0,
        })
        if error is not None:
            return {**base, "reason": error}
        index_records = [
            record for record in _record_list(index_result)
            if str(record.get("investigation_id") or "") == investigation_id
            and (not record.get("tenant_id") or str(record["tenant_id"]) == tenant)
        ]
        if not index_records:
            histories.append([])
            continue
        entity = str(index_records[0].get("entity") or index_records[0].get("domain") or "")
        result, error = await _invoke(active_store, _HISTORY_METHODS, {
            "tenant_id": tenant, "entity_key": entity,
            "limit": MAX_DURABLE_ITEMS, "offset": 0,
        })
        if error is not None:
            return {**base, "reason": error}
        histories.append([
            record for record in _record_list(result)
            if str(record.get("investigation_id") or "") == investigation_id
            and (not record.get("tenant_id") or str(record["tenant_id"]) == tenant)
        ])
    prior, current = histories
    if not prior and not current:
        return {**base, "reason": "no_durable_observations"}
    permitted: list[dict[str, Any]] = []
    for record in current + prior:
        allowed, _reason = _reference_permission(
            record, DownstreamOperation.DERIVED_INTELLIGENCE,
            runtime_mode=runtime_mode, tenant_id=tenant,
        )
        if allowed and _comparable(record):
            permitted.append(record)
    lineage = derived_lineage(prior + permitted)
    comparison = await _engine_comparison(
        active_engine, prior=prior, current=permitted,
        lineage=lineage, temporal=temporal_index(permitted, prior=prior),
    )
    comparison.update({
        "investigation_a": left, "investigation_b": right,
        "temporal": temporal_index(permitted, prior=prior), "lineage": lineage,
    })
    return comparison


async def latest_comparable_observation(
    manager, *, organization_id: Any, entity_type: str, entity: str,
    evidence_type: str, store=None, runtime_mode: Any = None,
    tenant_id: str | None = None,
) -> dict[str, Any]:
    base = {"entity_type": entity_type, "entity": entity,
            "evidence_type": evidence_type, "available": False,
            "reason": "comparable_observation_unavailable", "observation": None}
    active_store, _, _ = durable_components(manager, store=store)
    if active_store is None:
        return base
    tenant = tenant_id or str(organization_id)
    result, error = await _invoke(active_store, _HISTORY_METHODS, {
        "tenant_id": tenant, "entity_key": entity,
        "entity": entity, "domain": entity, "entity_type": entity_type,
        "evidence_type": evidence_type, "limit": MAX_DURABLE_ITEMS, "offset": 0,
    })
    if error is not None:
        return {**base, "reason": error}
    for record in _ordered(_record_list(result))[::-1]:
        if str(record.get("evidence_type") or "").upper() != evidence_type.upper():
            continue
        if record.get("tenant_id") and str(record["tenant_id"]) != tenant:
            continue
        if not _comparable(record):
            continue
        allowed, reason = _reference_permission(
            record, DownstreamOperation.DERIVED_INTELLIGENCE,
            runtime_mode=runtime_mode, tenant_id=tenant,
        )
        if not allowed:
            continue
        return {**base, "available": True, "reason": "observation_available",
                "observation": _history_item(record)}
    return base


async def get_historical_artifact(
    manager, *, organization_id: Any, artifact_id: str, store=None,
    runtime_mode: Any = None, tenant_id: str | None = None,
) -> dict[str, Any]:
    base = {"artifact_id": str(artifact_id)[:128], "available": False,
            "reason": "artifact_unavailable", "content_type": None,
            "content_base64": None, "metadata": {},
            "data_use_restrictions": []}
    active_store, _, _ = durable_components(manager, store=store)
    if active_store is None:
        return base
    tenant = tenant_id or str(organization_id)
    result, error = await _invoke(active_store, _ARTIFACT_READ_METHODS, {
        "artifact_id": str(artifact_id)[:128], "id": str(artifact_id)[:128],
        "organization_id": str(organization_id), "tenant_id": tenant,
    }, positional=(str(artifact_id)[:128],))
    if error is not None:
        return {**base, "reason": error}
    if result is None:
        return {**base, "reason": "artifact_not_found"}
    record = _record_dict(result) if isinstance(result, Mapping) else {}
    if record.get("tenant_id") and str(record["tenant_id"]) != tenant:
        return {**base, "reason": "tenant_mismatch"}
    allowed, reason = _reference_permission(
        record, DownstreamOperation.CUSTOMER_DISPLAY,
        runtime_mode=runtime_mode, tenant_id=tenant,
    )
    if not allowed:
        return {**base, "reason": reason}
    metadata = {
        key: value for key, value in record.items()
        if key not in {"data", "content", "bytes", "content_base64"}
    }
    if isinstance(result, Mapping) and result.get("sha256"):
        metadata["sha256"] = str(result["sha256"])[:128]
    content = result if isinstance(result, (bytes, bytearray)) else next(
        (result.get(key) for key in ("data", "content", "bytes")
         if isinstance(result.get(key), (bytes, bytearray)))
        if isinstance(result, Mapping) else (), None
    )
    encoded = record.get("content_base64")
    if content is not None and len(content) <= MAX_DURABLE_BYTES:
        encoded = base64.b64encode(bytes(content)).decode("ascii")
    if not isinstance(encoded, str) or not encoded:
        return {**base, "reason": "artifact_content_missing", "metadata": metadata,
                "content_type": record.get("content_type"),
                "data_use_restrictions": list(record.get("data_use_restrictions") or [])[:8]}
    if len(encoded) > MAX_DURABLE_BYTES * 2:
        return {**base, "reason": "artifact_too_large", "metadata": metadata}
    return {**base, "available": True, "reason": "artifact_available",
            "content_type": record.get("content_type"), "content_base64": encoded,
            "metadata": metadata,
            "data_use_restrictions": [
                str(value)[:64] for value in (record.get("data_use_restrictions") or ())[:8]
            ]}


async def reference_profile_versions(
    manager, *, organization_id: Any, reference_id: str, brand: str | None = None,
    store=None, tenant_id: str | None = None, runtime_mode: Any = None,
) -> dict[str, Any]:
    active_store, _, _ = durable_components(manager, store=store)
    if active_store is None:
        return {"reference_id": reference_id, "brand": brand, "available": False,
                "reason": "reference_registry_unavailable", "versions": []}
    tenant = tenant_id or str(organization_id)
    result, error = await _invoke(active_store, _REFERENCE_METHODS, {
        "profile_id": str(reference_id)[:128], "reference_id": str(reference_id)[:128],
        "brand": brand, "organization_id": str(organization_id),
        "tenant_id": tenant, "limit": MAX_DURABLE_ITEMS,
    }, positional=(str(reference_id)[:128],))
    if error is not None:
        return {"reference_id": reference_id, "brand": brand, "available": False,
                "reason": error, "versions": []}
    values = result if isinstance(result, (list, tuple)) else [result]
    versions: list[dict[str, Any]] = []
    for value in list(values)[:MAX_DURABLE_ITEMS]:
        raw = dict(value) if isinstance(value, Mapping) else {}
        if not isinstance(value, Mapping):
            record = _record_dict(value) or {}
        else:
            record = {
                "reference_id": raw.get("profile_id") or raw.get("reference_id"),
                "version_id": raw.get("version_id"),
                "brand": raw.get("brand"), "version": raw.get("version"),
                "registered_at": raw.get("created_at"), "status": raw.get("status"),
                "permission": raw.get("permission"),
                "content_fingerprint": raw.get("content_fingerprint"),
                "tenant_id": raw.get("organization_id") or raw.get("tenant_id"),
                "provenance": raw.get("provenance"),
            }
        identity = str(record.get("reference_id") or "")
        if identity and identity != str(reference_id) and not brand:
            continue
        if record.get("tenant_id") and str(record["tenant_id"]) != tenant:
            continue
        allowed, _reason = _reference_permission(
            record, DownstreamOperation.API_SERIALIZATION,
            runtime_mode=runtime_mode, tenant_id=tenant,
        )
        if not allowed:
            continue
        view = {
            "reference_id": identity, "version_id": record.get("version_id"),
            "brand": record.get("brand"), "version": _version_label(record.get("version")),
            "registered_at": record.get("registered_at"), "status": record.get("status"),
            "content_fingerprint": record.get("content_fingerprint"),
        }
        versions.append({key: value for key, value in view.items() if value is not None})
    return {"reference_id": reference_id, "brand": brand,
            "available": bool(versions),
            "reason": "versions_available" if versions else "reference_version_unavailable",
            "versions": versions[:MAX_DURABLE_ITEMS]}


async def run_durable_retention(
    manager, *, organization_id: Any, store=None, tenant_id: str | None = None,
) -> dict[str, Any]:
    active_store, _, _ = durable_components(manager, store=store)
    if active_store is None:
        return {"available": False, "reason": "durable_store_unavailable", "removed": 0}
    tenant = tenant_id or str(organization_id)
    result, error = await _invoke(active_store, _RETENTION_METHODS, {
        "organization_id": str(organization_id), "tenant_id": tenant,
    })
    if error is not None:
        return {"available": False, "reason": error, "removed": 0}
    removed = result.get("removed") if isinstance(result, Mapping) else result
    return {"available": True, "reason": "retention_applied",
            "removed": removed if isinstance(removed, int) else 0}


def permitted_durable_context(
    records: Iterable[Any], *, operation: DownstreamOperation,
    runtime_mode: Any = None, tenant_id: str | None = None,
) -> list[dict[str, Any]]:
    """Permitted evidence only, with source times, provenance and restrictions.

    Used by report/export/AI context builders. Restricted provider records are
    dropped rather than forwarded; hashing or aggregation never removes rights.
    """
    out: list[dict[str, Any]] = []
    for raw in list(records)[:MAX_DURABLE_ITEMS * 2]:
        record = _record_dict(raw)
        if record is None:
            continue
        allowed, _ = _reference_permission(
            record, operation, runtime_mode=runtime_mode, tenant_id=tenant_id
        )
        if not allowed:
            continue
        view = observation_temporal_view(record)
        out.append({
            "observation_id": str(record.get("observation_id") or record.get("fingerprint") or "")[:128],
            "domain": record.get("domain"),
            "evidence_type": str(record.get("evidence_type") or "UNKNOWN")[:64],
            "observed_at": view["source_observed_at"],
            "collected_at": view["collected_at"],
            "source_reported_first_seen_at": view["source_reported_first_seen_at"],
            "source_reported_last_seen_at": view["source_reported_last_seen_at"],
            "registration_created_at": view["registration_created_at"],
            "certificate_issuance_at": view["certificate_issuance_at"],
            "provenance": record.get("provenance"),
            "license_ref": record.get("license_ref"),
            "attribution": record.get("attribution"),
            "data_use_restrictions": [
                str(value)[:64] for value in (record.get("data_use_restrictions") or ())[:8]
            ],
        })
        if len(out) >= MAX_DURABLE_ITEMS:
            break
    return out


_REMOVE = object()


def external_ai_safe_finding(payload: Any, *, runtime_mode: Any = None,
                             tenant_id: str | None = None) -> dict[str, Any] | None:
    """Drop provider-restricted nodes before an external AI provider is called."""
    if not isinstance(payload, dict):
        return None
    cleaned = _safe_value(payload)
    if not isinstance(cleaned, dict):
        return None

    def walk(node: Any, depth: int = 0) -> Any:
        if depth > 6:
            return _REMOVE
        if isinstance(node, list):
            return [item for item in (walk(value, depth + 1) for value in node[:32])
                    if item is not _REMOVE]
        if not isinstance(node, dict):
            return node
        allowed, _reason = _reference_permission(
            node, DownstreamOperation.EXTERNAL_AI,
            runtime_mode=runtime_mode, tenant_id=tenant_id,
        )
        explicit_identity = any(
            isinstance(node.get(key), str) and node[key].strip()
            for key in ("provider_id", "source_id", "license_ref", "upstream_source",
                        "provider_source", "attribution")
        )
        if not allowed and (explicit_identity or provider_identity_views(node)):
            return _REMOVE
        for key in list(node):
            result = walk(node[key], depth + 1)
            if result is _REMOVE:
                node.pop(key, None)
            else:
                node[key] = result
        return node

    result = walk(cleaned)
    return result if isinstance(result, dict) else None


async def backfill_durable_history(
    manager, *, organization_id: Any, scan_id: Any, store=None,
    runtime_mode: Any = None, tenant_id: str | None = None,
    limit: int = MAX_DURABLE_ITEMS,
) -> DurableOutcome:
    """Bounded, idempotent backfill from authoritative persisted scan state.

    Never runs globally or at startup and never uses shared mutable state; the
    caller supplies one authorized scan for one organization.
    """
    active_store, _, _ = durable_components(manager, store=store)
    if active_store is None:
        return DurableOutcome(False, "durable_store_unavailable")
    from sqlalchemy import select
    from db.models import Scan

    async with manager.session() as db:
        await set_organization_context(db, organization_id)
        scan = (await db.execute(
            select(Scan).where(
                Scan.id == scan_id, Scan.organization_id == organization_id,
                Scan.status == "completed",
            )
        )).scalar_one_or_none()
        if scan is None:
            return DurableOutcome(False, "scan_not_authorized")
        try:
            results = await load_results(db, scan)
        except PersistenceError:
            return DurableOutcome(False, "persisted_results_unreadable")
    records: list[dict[str, Any]] = []
    seen: set[str] = set()
    for finding in results.findings:
        for observation in finding.evidence_observations:
            record = _record_dict(observation)
            if record is None:
                continue
            key = str(record.get("observation_id") or record.get("fingerprint") or "")
            if not key or key in seen:
                continue
            seen.add(key)
            records.append(record)
            if len(records) >= max(1, min(int(limit), MAX_DURABLE_ITEMS)):
                break
        if len(records) >= max(1, min(int(limit), MAX_DURABLE_ITEMS)):
            break
    marker = "backfill:" + str(scan_id) + ":" + str(PAYLOAD_VERSION)
    tenant = tenant_id or str(organization_id)
    existing, error = await _invoke(active_store, _HISTORY_METHODS, {
        "tenant_id": tenant, "entity_key": marker, "limit": 1, "offset": 0,
    })
    if error is None and _record_list(existing):
        return DurableOutcome(True, "backfill_already_applied")
    if error is not None:
        return DurableOutcome(False, "backfill_marker_unreadable")
    outcome = await prepare_durable_evidence(
        manager, organization_id=organization_id, investigation_id=str(scan_id),
        entity=results.brand, records=records, store=active_store,
        runtime_mode=runtime_mode, tenant_id=tenant_id,
        limit=max(1, min(int(limit), MAX_DURABLE_ITEMS)),
    )
    if outcome.accepted_observations:
        await _invoke(active_store, _OBSERVATION_WRITE_METHODS, {
            "tenant_id": tenant, "investigation_id": str(scan_id),
            "canonical_entity": marker, "source": "backfill-index",
            "source_record_id": marker,
            "content_fingerprint": hashlib.sha256(marker.encode("utf-8")).hexdigest(),
            "source_observed_at": datetime.now(timezone.utc).isoformat(),
            "observation_type": "BACKFILL_MARKER",
            "payload": {"scan_id": str(scan_id), "payload_version": PAYLOAD_VERSION,
                        "observation_count": outcome.accepted_observations},
        })
    return outcome


# ---------------------------------------------------------------------------
# DIE-09C: authenticated reference management. These helpers write only through
# DurableEvidenceStore. Registering bytes never establishes domain ownership or
# authorization, and every read re-checks provider policy and explicit permission.
# ---------------------------------------------------------------------------


async def create_reference_profile(
    manager, *, organization_id: Any, brand: str,
    official_domains: Iterable[Any] = (), aliases: Iterable[Any] = (),
    source: str = "local reference fixture", permission: str = "LOCAL_REGISTERED",
    data_use_restrictions: Iterable[Any] = (), created_by: Any = None,
    store=None, runtime_mode: Any = None, tenant_id: str | None = None,
) -> dict[str, Any]:
    active_store, _, _ = durable_components(manager, store=store)
    if active_store is None:
        return {"reference_id": "", "brand": str(brand)[:120], "available": False,
                "reason": "durable_store_unavailable"}
    tenant = tenant_id or str(organization_id)
    name = str(brand or "").strip()[:120]
    if not name:
        raise ReferenceValidationError("brand is required")
    domains = sorted({domain for domain in (
        normalize_domain(item) for item in list(official_domains)[:20]
    ) if domain})
    names = sorted({str(item).strip().lower()[:120] for item in list(aliases)[:20]
                    if str(item).strip()})
    metadata = _reference_metadata(
        source=source, permission=permission, restrictions=data_use_restrictions,
        official_domains=domains, aliases=names,
    )
    allowed, reason = _reference_permission(
        metadata, DownstreamOperation.POSTGRES_PERSISTENCE,
        runtime_mode=runtime_mode, tenant_id=tenant,
    )
    if not allowed:
        raise ReferencePermissionDenied(reason)
    profile_id, error = await _invoke(active_store, ("put_reference_profile",), {
        "tenant_id": tenant, "brand": name, "source": metadata["source"],
        "permission": metadata["permission"], "created_by": created_by,
        "asset_metadata": {"official_domains": domains, "aliases": names},
        "restrictions": metadata["data_use_restrictions"], "status": "ACTIVE",
    })
    if error is not None:
        raise PersistenceError("reference_profile_write_failed:" + error)
    return {
        "reference_id": _opaque_id(profile_id) or "", "brand": name,
        "official_domains": domains, "aliases": names, "status": "ACTIVE",
        "available": True, "reason": "reference_profile_registered",
    }


async def register_reference_asset(
    manager, *, organization_id: Any, data: bytes,
    media_type: str = "image/png", purpose: str = "reference_asset",
    source: str = "local reference fixture", permission: str = "LOCAL_REGISTERED",
    data_use_restrictions: Iterable[Any] = (), store=None, runtime_mode: Any = None,
    tenant_id: str | None = None, config: Any = None,
) -> dict[str, Any]:
    active_store, _, _ = durable_components(manager, store=store)
    if active_store is None:
        return {"asset_id": "", "available": False,
                "reason": "durable_store_unavailable"}
    tenant = tenant_id or str(organization_id)
    config = config or VisualConfig()
    if not isinstance(data, (bytes, bytearray)):
        raise ReferenceValidationError("asset bytes are required")
    raw = bytes(data)
    if not raw:
        raise ReferenceValidationError("asset is empty")
    limit = min(int(config.max_image_bytes), _MAX_REFERENCE_ASSET_BYTES)
    if len(raw) > limit:
        raise PayloadTooLarge(f"Reference asset exceeds the {limit}-byte limit")
    declared = str(media_type or "").strip().lower()[:64]
    if declared not in _REFERENCE_MEDIA_FORMATS:
        raise ReferenceValidationError("unsupported media type")
    metadata = _reference_metadata(
        source=source, permission=permission, restrictions=data_use_restrictions,
        purpose=str(purpose or "reference_asset")[:48],
    )
    allowed, reason = _reference_permission(
        metadata, DownstreamOperation.POSTGRES_PERSISTENCE,
        runtime_mode=runtime_mode, tenant_id=tenant,
    )
    if not allowed:
        raise ReferencePermissionDenied(reason)
    if _load_image is None:
        raise PersistenceError("image_validator_unavailable")
    _image, status, image_reason = _load_image(raw, config)
    if status not in ("OBSERVED", "BLANK"):
        raise ReferenceValidationError("invalid image:" + str(image_reason)[:64])
    try:
        from PIL import Image  # Pillow is already required by the DIE-08 analyzer

        with Image.open(BytesIO(raw)) as probe:
            actual = str(probe.format or "").upper()
            width, height = int(probe.width), int(probe.height)
    except Exception as exc:  # noqa: BLE001 - fail closed on undecodable bytes
        raise ReferenceValidationError("image_could_not_be_read") from exc
    if _REFERENCE_MEDIA_FORMATS[declared] != actual:
        raise ReferenceValidationError("media type does not match image bytes")
    digest = asset_sha256(raw) if asset_sha256 else hashlib.sha256(raw).hexdigest()
    asset_id = str(artifact_id_for(tenant, digest)) if artifact_id_for else ""
    if not asset_id:
        raise PersistenceError("artifact_identity_unavailable")
    _, error = await _invoke(active_store, ("put_artifact",), {
        "tenant_id": tenant, "data": raw, "media_type": declared,
        "purpose": metadata["purpose"],
        "provenance": {"source": metadata["source"],
                       "permission": metadata["permission"]},
        "restrictions": metadata["data_use_restrictions"],
    })
    if error is not None:
        raise PersistenceError("reference_asset_write_failed:" + error)
    return {
        "asset_id": asset_id, "available": True, "reason": "reference_asset_registered",
        "sha256": digest, "byte_length": len(raw), "media_type": declared,
        "purpose": metadata["purpose"], "width": width, "height": height,
    }


async def create_reference_version(
    manager, *, organization_id: Any, reference_id: str, version: str,
    asset_ids: Iterable[Any], source: str = "local reference fixture",
    permission: str = "LOCAL_REGISTERED", data_use_restrictions: Iterable[Any] = (),
    brand: str | None = None, created_by: Any = None, store=None,
    runtime_mode: Any = None, tenant_id: str | None = None,
) -> dict[str, Any]:
    active_store, _, _ = durable_components(manager, store=store)
    if active_store is None:
        return {"reference_id": str(reference_id)[:128], "version_id": "",
                "version": str(version), "available": False,
                "reason": "durable_store_unavailable"}
    tenant = tenant_id or str(organization_id)
    label = str(version or "").strip().upper()[:8]
    if label not in ("V1", "V2"):
        raise ReferenceValidationError("version must be V1 or V2")
    profile = str(reference_id or "").strip()[:128]
    if not profile:
        raise ReferenceValidationError("reference_id is required")
    metadata = _reference_metadata(
        source=source, permission=permission, restrictions=data_use_restrictions,
        version=label,
    )
    allowed, reason = _reference_permission(
        metadata, DownstreamOperation.POSTGRES_PERSISTENCE,
        runtime_mode=runtime_mode, tenant_id=tenant,
    )
    if not allowed:
        raise ReferencePermissionDenied(reason)

    ids = [str(item).strip()[:128] for item in list(asset_ids)[:8] if str(item).strip()]
    if not ids:
        raise ReferenceValidationError("at least one asset_id is required")
    if len(set(ids)) != len(ids):
        raise ReferenceValidationError("duplicate asset_id")
    hashes: dict[str, str] = {}
    for identifier in ids:
        result, error = await _invoke(active_store, _ARTIFACT_READ_METHODS, {
            "tenant_id": tenant, "artifact_id": identifier, "id": identifier,
            "organization_id": str(organization_id),
        }, positional=(identifier,))
        if error is not None or result is None:
            raise ReferenceValidationError("asset_not_registered")
        record = _record_dict(result) or {}
        if record.get("tenant_id") and str(record["tenant_id"]) != tenant:
            raise ReferencePermissionDenied("asset_tenant_mismatch")
        asset_ok, asset_reason = _reference_permission(
            record, DownstreamOperation.CUSTOMER_DISPLAY,
            runtime_mode=runtime_mode, tenant_id=tenant,
        )
        if not asset_ok:
            raise ReferencePermissionDenied(asset_reason)
        raw_digest = result.get("sha256") if isinstance(result, Mapping) else None
        digest = str(raw_digest or record.get("content_fingerprint") or "")[:128]
        if len(digest) != 64 or any(char not in "0123456789abcdef" for char in digest.lower()):
            raise ReferenceValidationError("asset_digest_unavailable")
        hashes[identifier] = "sha256:" + digest.lower()

    fingerprint = hashlib.sha256(json.dumps({
        "version": label, "asset_hashes": hashes, "source": metadata["source"],
        "permission": metadata["permission"],
    }, separators=(",", ":"), sort_keys=True).encode("utf-8")).hexdigest()
    existing, error = await _invoke(active_store, ("list_reference_versions",), {
        "tenant_id": tenant, "profile_id": profile, "reference_id": profile,
        "limit": MAX_DURABLE_ITEMS,
    }, positional=(profile,))
    if error is not None:
        raise PersistenceError("reference_version_history_unavailable:" + error)
    for row in (existing if isinstance(existing, (list, tuple)) else []):
        if not isinstance(row, Mapping):
            continue
        row_tenant = str(row.get("organization_id") or row.get("tenant_id") or "")
        if row_tenant and row_tenant != tenant:
            continue
        identity = str(row.get("profile_id") or row.get("reference_id") or "")
        if identity and identity != profile:
            continue
        if str(row.get("version") or "") not in (str(_version_number(label)), label):
            continue
        if str(row.get("content_fingerprint") or "") == fingerprint:
            return {
                "reference_id": profile, "version_id": str(row.get("version_id") or "")[:128],
                "version": label, "available": True, "reason": "reference_version_unchanged",
                "brand": row.get("brand"), "asset_hashes": hashes, "asset_ids": ids,
                "content_fingerprint": fingerprint, "status": "IMMUTABLE",
            }
        raise PersistenceConflict("reference version is immutable")

    version_id, error = await _invoke(active_store, ("put_reference_version",), {
        "tenant_id": tenant, "profile_id": profile, "source": metadata["source"],
        "permission": metadata["permission"], "created_by": created_by,
        "brand": str(brand or "")[:120], "version": _version_number(label),
        "asset_metadata": {"version": label, "asset_hashes": hashes,
                           "asset_ids": ids, "content_fingerprint": fingerprint},
        "artifact_refs": ids,
        "provenance": {"source": metadata["source"], "permission": metadata["permission"]},
        "restrictions": metadata["data_use_restrictions"],
    })
    if error is not None:
        raise PersistenceError("reference_version_write_failed:" + error)
    return {
        "reference_id": profile, "version_id": _opaque_id(version_id) or "",
        "version": label, "available": True, "reason": "reference_version_created",
        "brand": str(brand or "")[:120], "asset_hashes": hashes, "asset_ids": ids,
        "content_fingerprint": fingerprint, "status": "IMMUTABLE",
    }


async def get_reference_profile(
    manager, *, organization_id: Any, reference_id: str,
    store=None, runtime_mode: Any = None, tenant_id: str | None = None,
) -> dict[str, Any]:
    base = {"reference_id": str(reference_id)[:128], "brand": None, "version": None,
            "status": "unavailable", "available": False,
            "reason": "reference_profile_unavailable",
            "official_domains": [], "aliases": []}
    active_store, _, _ = durable_components(manager, store=store)
    if active_store is None:
        return base
    tenant = tenant_id or str(organization_id)
    profile = str(reference_id or "").strip()[:128]
    result, error = await _invoke(active_store, ("list_reference_versions",), {
        "tenant_id": tenant, "profile_id": profile, "reference_id": profile,
        "limit": MAX_DURABLE_ITEMS,
    }, positional=(profile,))
    if error is not None:
        return {**base, "reason": error}
    rows = result if isinstance(result, (list, tuple)) else []
    permitted: list[tuple[int, Mapping[str, Any]]] = []
    for row in rows:
        if not isinstance(row, Mapping):
            continue
        identity = str(row.get("profile_id") or row.get("reference_id") or "")
        if identity and identity != profile:
            continue
        row_tenant = str(row.get("organization_id") or row.get("tenant_id") or "")
        if row_tenant and row_tenant != tenant:
            continue
        record = dict(row)
        allowed, _reason = _reference_permission(
            record, DownstreamOperation.API_SERIALIZATION,
            runtime_mode=runtime_mode, tenant_id=tenant,
        )
        if allowed:
            permitted.append((_version_number(_version_label(row.get("version"))), record))
    if not permitted:
        return {**base, "reason": "reference_profile_not_found"}
    _number, newest = max(permitted, key=lambda item: item[0])
    assets = newest.get("asset_metadata")
    assets = assets if isinstance(assets, Mapping) else {}
    return {
        "reference_id": profile, "brand": str(newest.get("brand") or "")[:120] or None,
        "version": _version_label(newest.get("version")) or None,
        "status": "ACTIVE", "available": True, "reason": "reference_profile_available",
        "official_domains": [str(value)[:253] for value in list(assets.get("official_domains") or [])[:20]],
        "aliases": [str(value)[:120] for value in list(assets.get("aliases") or [])[:20]],
    }


async def get_reference_version(
    manager, *, organization_id: Any, version_id: str,
    store=None, runtime_mode: Any = None, tenant_id: str | None = None,
) -> dict[str, Any]:
    base = {"reference_id": "", "version_id": str(version_id)[:128],
            "version": "", "status": "unavailable", "available": False,
            "reason": "reference_version_unavailable", "brand": None,
            "asset_hashes": {}, "asset_ids": [], "content_fingerprint": None,
            "permission": None, "registered_at": None}
    active_store, _, _ = durable_components(manager, store=store)
    if active_store is None:
        return base
    tenant = tenant_id or str(organization_id)
    identifier = str(version_id or "").strip()[:128]
    result, error = await _invoke(active_store, ("get_reference_version",), {
        "tenant_id": tenant, "version_id": identifier, "id": identifier,
    }, positional=(identifier,))
    if error is not None or result is None:
        return {**base, "reason": "reference_version_not_found"}
    record = dict(result) if isinstance(result, Mapping) else (_record_dict(result) or {})
    row_tenant = str(record.get("organization_id") or record.get("tenant_id") or "")
    if row_tenant and row_tenant != tenant:
        return {**base, "reason": "reference_version_tenant_mismatch"}
    allowed, reason = _reference_permission(
        record, DownstreamOperation.CUSTOMER_DISPLAY,
        runtime_mode=runtime_mode, tenant_id=tenant,
    )
    if not allowed:
        return {**base, "reason": reason}
    assets = record.get("asset_metadata")
    assets = assets if isinstance(assets, Mapping) else {}
    hashes = assets.get("asset_hashes")
    ids = assets.get("asset_ids")
    refs = record.get("artifact_refs")
    return {
        "reference_id": str(record.get("profile_id") or record.get("reference_id") or "")[:128],
        "version_id": str(record.get("version_id") or identifier)[:128],
        "version": _version_label(record.get("version")),
        "status": str(record.get("status") or "IMMUTABLE")[:32],
        "available": True, "reason": "reference_version_available",
        "brand": str(record.get("brand") or "")[:120] or None,
        "asset_hashes": {str(key)[:128]: str(value)[:128]
                         for key, value in dict(hashes).items()} if isinstance(hashes, Mapping) else {},
        "asset_ids": [str(value)[:128] for value in list(
            ids if ids is not None else refs or []
        )[:8]],
        "content_fingerprint": str(record.get("content_fingerprint") or "")[:128] or None,
        "permission": str(record.get("permission") or "")[:128] or None,
        "registered_at": str(record.get("created_at") or "")[:64] or None,
    }

# ---------------------------------------------------------------------------
# DIE-11 relationship integration. The engine and store are existing modules;
# this section only reuses observations that were already collected by the
# investigation flow. It never collects, scans for expansion, changes a budget,
# promotes the shadow policy or derives a threat verdict from association size.
# ---------------------------------------------------------------------------

RELATIONSHIP_LIMITS = {
    "observations": 200,
    "edges": 200,
    "clusters": 50,
    "api": 200,
    "explanations": 8,
}


def relationship_store(manager: Any) -> Any | None:
    """Return the existing tenant-scoped relationship store, if available."""
    try:
        from .relationship_store import RelationshipStore
    except Exception:  # noqa: BLE001 - parallel-authored seam
        return None
    return RelationshipStore(manager)


def _observed_relationships(records: Iterable[Any], *, tenant_id: str) -> list[dict[str, Any]]:
    """Project already-collected observations into typed relationship records.

    Typed resource fields are populated only from an unambiguous value that was
    already present in the observation (for example an A-record string that is a
    valid IP). Ambiguous values stay generic; nothing is invented or re-fetched.
    """
    import ipaddress

    from core.intelligence.evidence import EvidenceType

    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    for raw in list(records or ())[:RELATIONSHIP_LIMITS["observations"]]:
        record = _record_dict(raw)
        if record is None:
            continue
        item = dict(record)
        observation_id = str(
            item.get("observation_id") or item.get("fingerprint") or ""
        )
        if not observation_id or observation_id in seen:
            continue
        seen.add(observation_id)
        item.setdefault("tenant_id", tenant_id)
        evidence_type = str(item.get("evidence_type") or "").upper()
        value = str(item.get("value") or "").strip()
        try:
            kind = EvidenceType(evidence_type)
        except ValueError:
            kind = None
        if kind is not None and value:
            if kind in {EvidenceType.DNS_A, EvidenceType.DNS_AAAA}:
                addresses = [
                    part.strip() for part in value.split(",")
                    if part.strip()
                ]
                valid = []
                for address in addresses[:8]:
                    try:
                        ipaddress.ip_address(address)
                    except ValueError:
                        continue
                    valid.append(address)
                if valid:
                    item["ip"] = valid
            elif kind is EvidenceType.DNS_NS:
                item["nameserver"] = value[:253]
            elif kind is EvidenceType.DNS_MX:
                item["mailserver"] = value[:253]
            elif kind is EvidenceType.CERTIFICATE_OBSERVATION and " " not in value:
                item.setdefault("san", [value[:253]])
        out.append(item)
    return out


def _store_edges(result: Any, *, tenant_id: str, investigation_id: uuid.UUID) -> list[dict[str, Any]]:
    """Convert engine edges into bounded, reference-only store edges."""
    from core.relationships import Direction

    edges: list[dict[str, Any]] = []
    for edge in list(result.edges)[:RELATIONSHIP_LIMITS["edges"]]:
        record = edge.to_dict()
        restrictions = [str(value) for value in record.get("restrictions") or ()]
        edges.append({
            "source_entity": str(record["source_entity"]["value"])[:512],
            "target_entity": str(record["target_entity"]["value"])[:512],
            "relationship_type": str(record["relationship_type"])[:64],
            "relationship_level": str(record["strength"])[:64],
            "direction": (
                "UNDIRECTED"
                if edge.direction is Direction.BIDIRECTIONAL else "DIRECTED"
            ),
            "first_observed_at": str(record.get("first_observed_at") or "UNKNOWN"),
            "last_observed_at": str(record.get("last_observed_at") or "UNKNOWN"),
            "metadata": {
                "explanation": str(record.get("explanation") or "")[:400],
                "strength": str(record["strength"]),
                "status": str(record.get("status") or "UNKNOWN"),
                "algorithm_version": str(record.get("algorithm_version") or ""),
                "enforcement": str(result.enforcement),
                "relationship_id": str(record.get("relationship_id") or ""),
            },
            "restrictions": restrictions[:16],
            "evidence": [
                {
                    "evidence_ref": str(observation_id)[:255],
                    "source": str(record.get("provenance") or "UNATTRIBUTED")[:128],
                    "restrictions": restrictions[:16],
                }
                for observation_id in record.get("supporting_observation_ids") or ()
            ][:16],
        })
    return edges


async def _store_clusters(
    store: Any, *, tenant_id: uuid.UUID, result: Any,
    written: Mapping[str, Any],
) -> dict[str, Any]:
    """Persist immutable cluster versions keyed to the edges just written."""
    digests = [str(value) for value in written.get("edge_digests") or ()]
    engine_edge_ids = [edge.relationship_id for edge in result.edges]
    by_engine_id = dict(zip(engine_edge_ids, digests))
    outcome: dict[str, Any] = {"clusters": 0, "versions": 0, "idempotent": 0}
    for cluster in list(result.clusters)[:RELATIONSHIP_LIMITS["clusters"]]:
        members = [
            by_engine_id[value] for value in cluster.edges
            if value in by_engine_id
        ]
        if len(members) < 2:
            continue
        key = hashlib.sha256(
            ("|".join((str(tenant_id), cluster.cluster_id))).encode("utf-8")
        ).hexdigest()
        payload = {
            "cluster_key": key,
            "label": str(cluster.category.value)[:255],
            "members": members,
            "metadata": {
                "category": str(cluster.category.value),
                "status": str(cluster.status.value),
                "algorithm_version": str(cluster.algorithm_version),
                "enforcement": str(result.enforcement),
                "cluster_id": str(cluster.cluster_id)[:128],
                "created_at": str(cluster.created_at)[:64],
                "updated_at": str(cluster.updated_at)[:64],
                "lineage": "|".join(cluster.lineage)[:400],
            },
            "restrictions": [
                "ASSOCIATION_ONLY_NO_COMMON_CONTROL",
                "NO_THREAT_VERDICT_INHERITANCE",
                "SHADOW_EXPERIMENTAL",
            ],
        }
        saved = await store.put_cluster(tenant_id, payload)
        outcome["clusters"] += 1
        outcome["versions" if not saved.get("idempotent") else "idempotent"] += 1
    return outcome


async def run_relationship_observe(
    manager: Any, *, tenant_id: uuid.UUID, investigation_id: uuid.UUID,
    records: Iterable[Any], context: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Reuse collected evidence for bounded, shadow-only relationship output."""
    store = relationship_store(manager)
    if store is None:
        return {"available": False, "reason": "relationship_store_unavailable"}
    try:
        from core.relationships import RelationshipEngine
    except Exception:  # noqa: BLE001 - parallel-authored seam
        return {"available": False, "reason": "relationship_engine_unavailable"}

    ctx = dict(context or {})
    ctx.setdefault("tenant_id", str(tenant_id))
    supplied = _observed_relationships(records, tenant_id=str(tenant_id))
    try:
        engine = RelationshipEngine(
            str(tenant_id), now=str(ctx.get("evaluated_at") or "UNKNOWN")
        )
        result = engine.observe(supplied, context=ctx)
    except Exception:  # noqa: BLE001 - never break the investigation
        logger.exception("Relationship engine failed for %s", investigation_id)
        return {"available": False, "reason": "relationship_engine_error"}

    # Server-generated descriptive associations are returned even when the
    # store has no investigation anchor (a standalone URL inspection has no
    # scan row). They are additive and never a verdict or a score.
    associations = [
        {
            "source_entity": str(edge.source_entity.value)[:253],
            "target_entity": str(edge.target_entity.value)[:253],
            "relationship_type": edge.relationship_type.value,
            "strength": edge.strength.value,
            "explanation": str(edge.explanation)[:400],
            "restrictions": list(edge.restrictions)[:8],
        }
        for edge in list(result.edges)[:RELATIONSHIP_LIMITS["edges"]]
    ]
    base = {
        "algorithm_version": result.algorithm_version,
        "enforcement": str(result.enforcement),
        "edges_observed": len(result.edges),
        "excluded_evidence": list(result.excluded_evidence)[:20],
        "associations": associations,
    }
    if not result.edges:
        return {**base, "available": True, "clusters": 0, "edge_digests": []}
    try:
        written = await store.put_edges(
            tenant_id, investigation_id,
            _store_edges(result, tenant_id=str(tenant_id),
                         investigation_id=investigation_id),
        )
        clusters = await _store_clusters(
            store, tenant_id=tenant_id, result=result, written=written
        )
    except Exception:  # noqa: BLE001 - additive, never fails the investigation
        logger.exception("Relationship persistence failed for %s", investigation_id)
        return {**base, "available": False, "reason": "relationship_persistence_unavailable"}
    return {
        **base, "available": True,
        "edges_written": written.get("inserted", 0) + written.get("updated", 0),
        "evidence_written": written.get("evidence_inserted", 0)
        + written.get("evidence_updated", 0),
        "edge_digests": list(written.get("edge_digests") or ())[:RELATIONSHIP_LIMITS["edges"]],
        "clusters": clusters,
    }


async def relationship_explanations_for_entity(
    manager: Any, *, tenant_id: uuid.UUID, entity: str,
    limit: int = RELATIONSHIP_LIMITS["explanations"],
) -> list[dict[str, Any]]:
    """Only server-generated explanations from persisted, permitted edges."""
    store = relationship_store(manager)
    if store is None:
        return []
    size = max(0, min(int(limit or 0), RELATIONSHIP_LIMITS["explanations"]))
    if size == 0:
        return []
    try:
        payload = await store.get_entity_relationships(tenant_id, entity, limit=size)
    except Exception:  # noqa: BLE001 - AI must degrade without relationship data
        logger.exception("Relationship read failed for entity explanation")
        return []
    out: list[dict[str, Any]] = []
    for edge in payload.get("items", [])[:size]:
        metadata = edge.get("metadata")
        if not isinstance(metadata, Mapping):
            continue
        explanation = metadata.get("explanation")
        if not isinstance(explanation, str) or not explanation.strip():
            continue
        if metadata.get("enforcement") not in (None, "SHADOW_EXPERIMENTAL"):
            continue
        out.append({
            "source": "SERVER_GENERATED",
            "explanation": explanation.strip()[:400],
            "strength": str(metadata.get("strength") or "UNKNOWN_OR_CONFLICTED")[:64],
            "restrictions": [
                str(value)[:64] for value in (edge.get("restrictions") or [])[:8]
            ],
        })
    return out


def _relationship_tables() -> Any | None:
    try:
        from . import relationship_models as models
    except Exception:  # noqa: BLE001 - parallel-authored seam
        return None
    return models


async def list_investigation_clusters(
    db: AsyncSession, *, tenant_id: uuid.UUID, investigation_id: uuid.UUID,
    limit: int = 20, offset: int = 0,
) -> dict[str, Any]:
    """Bounded, stable list of clusters whose current members share an investigation."""
    models = _relationship_tables()
    if models is None:
        return {"items": [], "next_offset": None}
    size = max(1, min(int(limit), RELATIONSHIP_LIMITS["api"]))
    start = max(0, int(offset))
    clusters, members, edges = (
        models.relationship_clusters, models.cluster_members,
        models.relationship_edges,
    )
    statement = (
        select(
            clusters.c.cluster_id, clusters.c.label, clusters.c.status,
            clusters.c.current_version, clusters.c.current_version_id,
            clusters.c.updated_at, clusters.c.restrictions, clusters.c.metadata,
        )
        .join(members, members.c.cluster_id == clusters.c.cluster_id)
        .join(edges, edges.c.edge_id == members.c.edge_id)
        .where(
            clusters.c.organization_id == tenant_id,
            members.c.organization_id == tenant_id,
            edges.c.organization_id == tenant_id,
            edges.c.investigation_id == investigation_id,
            clusters.c.status == models.CLUSTER_ACTIVE,
            members.c.version_id == clusters.c.current_version_id,
            members.c.membership_status == models.MEMBER_ACTIVE,
        )
        .distinct()
        .order_by(clusters.c.updated_at.desc(), clusters.c.cluster_id.desc())
        .limit(size + 1).offset(start)
    )
    rows = (await db.execute(statement)).mappings().all()
    items = [
        {
            "cluster_id": str(row["cluster_id"]),
            "label": str(row["label"])[:255],
            "status": str(row["status"])[:16],
            "version": int(row["current_version"]),
            "version_id": str(row["current_version_id"]),
            "updated_at": row["updated_at"].isoformat() if row["updated_at"] else None,
            "category": str((row["metadata"] or {}).get("category") or "infrastructure"),
            "restrictions": [str(value) for value in (row["restrictions"] or [])[:8]],
        }
        for row in rows[:size]
    ]
    return {
        "items": items,
        "next_offset": start + size if len(rows) > size else None,
    }


async def list_cluster_supporting_evidence(
    db: AsyncSession, *, tenant_id: uuid.UUID, cluster_id: uuid.UUID,
    limit: int = 20, offset: int = 0,
) -> dict[str, Any]:
    """Reference-only evidence behind a cluster's current membership."""
    models = _relationship_tables()
    if models is None:
        return {"items": [], "next_offset": None}
    size = max(1, min(int(limit), RELATIONSHIP_LIMITS["api"]))
    start = max(0, int(offset))
    clusters, members, evidence = (
        models.relationship_clusters, models.cluster_members,
        models.relationship_evidence,
    )
    statement = (
        select(
            evidence.c.evidence_ref, evidence.c.source, evidence.c.observed_at,
            evidence.c.retention_until, evidence.c.restrictions,
        )
        .join(members, members.c.edge_id == evidence.c.edge_id)
        .join(clusters, clusters.c.cluster_id == members.c.cluster_id)
        .where(
            clusters.c.organization_id == tenant_id,
            clusters.c.cluster_id == cluster_id,
            members.c.organization_id == tenant_id,
            evidence.c.organization_id == tenant_id,
            members.c.version_id == clusters.c.current_version_id,
            members.c.membership_status == models.MEMBER_ACTIVE,
            evidence.c.lifecycle_status == models.EVIDENCE_ACTIVE,
        )
        .order_by(evidence.c.observed_at.desc(), evidence.c.evidence_ref.desc())
        .limit(size + 1).offset(start)
    )
    rows = (await db.execute(statement)).mappings().all()
    items = [
        {
            "evidence_ref": str(row["evidence_ref"])[:255],
            "source": str(row["source"])[:128],
            "observed_at": row["observed_at"].isoformat() if row["observed_at"] else None,
            "restrictions": [str(value) for value in (row["restrictions"] or [])[:8]],
            "reference_only": True,
        }
        for row in rows[:size]
    ]
    return {"items": items, "next_offset": start + size if len(rows) > size else None}


async def list_graph_edges(
    db: AsyncSession, *, tenant_id: uuid.UUID,
    entity: str | None = None, relationship_type: str | None = None,
    status: str | None = None, limit: int = 50, offset: int = 0,
) -> dict[str, Any]:
    """Filtered, bounded graph slice; never an unrestricted graph query."""
    models = _relationship_tables()
    if models is None:
        return {"items": [], "next_offset": None}
    size = max(1, min(int(limit), 100))
    start = max(0, min(int(offset), 1000))
    edges = models.relationship_edges
    conditions = [
        edges.c.organization_id == tenant_id,
        edges.c.lifecycle_status == models.EDGE_ACTIVE,
    ]
    if entity:
        key = str(entity).strip().lower().rstrip(".")[:512]
        conditions.append(
            (edges.c.source_entity == key) | (edges.c.target_entity == key)
        )
    if relationship_type:
        conditions.append(
            edges.c.relationship_type == str(relationship_type).strip().upper()[:64]
        )
    if status:
        conditions.append(edges.c.lifecycle_status == str(status).strip().upper()[:16])
    statement = (
        select(
            edges.c.edge_id, edges.c.source_entity, edges.c.target_entity,
            edges.c.relationship_type, edges.c.relationship_level,
            edges.c.direction, edges.c.last_observed_at, edges.c.evidence_count,
            edges.c.restrictions, edges.c.metadata,
        )
        .where(*conditions)
        .order_by(edges.c.last_observed_at.desc(), edges.c.edge_id.desc())
        .limit(size + 1).offset(start)
    )
    rows = (await db.execute(statement)).mappings().all()
    items = [
        {
            "edge_id": str(row["edge_id"]),
            "source_entity": str(row["source_entity"]),
            "target_entity": str(row["target_entity"]),
            "relationship_type": str(row["relationship_type"]),
            "strength": str(row["relationship_level"]),
            "direction": str(row["direction"]),
            "last_observed_at": (
                row["last_observed_at"].isoformat() if row["last_observed_at"] else None
            ),
            "evidence_count": int(row["evidence_count"]),
            "restrictions": [str(value) for value in (row["restrictions"] or [])[:8]],
            "explanation": str((row["metadata"] or {}).get("explanation") or "")[:400],
            "enforcement": "SHADOW_EXPERIMENTAL",
        }
        for row in rows[:size]
    ]
    return {"items": items, "next_offset": start + size if len(rows) > size else None}


# ---------------------------------------------------------------------------
# DIE-12 monitoring integration. The DIE-12 components are authored in
# parallel, so they are imported defensively. Every missing or failing seam
# returns an explicit unavailable outcome; no watchlist item, job, alert or
# history entry is ever invented.
# ---------------------------------------------------------------------------

MONITORING_LIMITS = {
    "items": 100, "jobs": 100, "alerts": 100, "history": 100,
    "evidence": 200, "occurrences": 50, "links": 20,
}


def _mclass(module: str, name: str) -> Any:
    try:
        return getattr(importlib.import_module(module), name)
    except Exception:  # noqa: BLE001 - parallel-authored seam
        return None


def _mrecord(value: Any) -> dict[str, Any] | None:
    """Bounded projection of a store/service record for API responses."""
    if isinstance(value, Mapping):
        raw = dict(value)
    elif hasattr(value, "model_dump"):
        raw = value.model_dump(mode="json")
    elif hasattr(value, "to_dict"):
        raw = value.to_dict()
    elif hasattr(value, "__dict__"):
        raw = vars(value)
    else:
        return None
    out: dict[str, Any] = {}
    for key, item in list(raw.items())[:40]:
        name = str(key)[:64]
        if name in {"raw_ref", "path", "file_path", "content_base64"}:
            continue
        out[name] = _safe_value(item)
    return out


def _mlist(result: Any, keys: tuple[str, ...] = ("items", "records", "rows")) -> list[dict[str, Any]]:
    if result is None:
        return []
    if isinstance(result, Mapping):
        for key in keys + ("results", "history", "jobs", "alerts", "occurrences"):
            value = result.get(key)
            if isinstance(value, (list, tuple)):
                return [
                    record for record in
                    (_mrecord(item) for item in value[:MONITORING_LIMITS["evidence"]])
                    if record is not None
                ]
        record = _mrecord(result)
        return [record] if record else []
    if isinstance(result, (list, tuple)):
        return [
            record for record in
            (_mrecord(item) for item in result[:MONITORING_LIMITS["evidence"]])
            if record is not None
        ]
    return []


async def _mcall(obj: Any, names: tuple[str, ...], *payloads: dict[str, Any]) -> tuple[Any, str | None]:
    """Call the first available duck-typed method with bounded payload variants."""
    if obj is None:
        return None, "component_unavailable"
    reason = "method_unavailable"
    for payload in payloads:
        result, error = await _invoke(obj, names, payload)
        if error is None:
            return result, None
        reason = error
    return None, reason


def monitoring_components(
    manager: Any, *, store: Any = None, clock: Any = None, worker_id: str = "monitoring-worker"
) -> dict[str, Any]:
    """Resolve the authored DIE-12 seams once per manager, never fabricate them."""
    cached = getattr(manager, "_die12_components", None)
    if cached is None:
        store_cls = _mclass("persistence.monitoring_store", "MonitoringStore")
        injected = getattr(manager, "monitoring_store", None)
        active_store = store if store is not None else (
            injected if injected is not None else _construct_component(store_cls, manager)
        )
        watchlist_cls = _mclass("core.monitoring.watchlist", "WatchlistService")
        claimer_cls = _mclass("core.monitoring.scheduler", "JobClaimer")
        quota_cls = _mclass("core.monitoring.quotas", "MonitoringQuotaManager")
        alert_cls = _mclass("core.monitoring.alerts", "AlertLifecycle")
        policy_cls = _mclass("core.monitoring.policy", "AlertPolicy")
        engine_cls = _mclass("core.monitoring.engine", "MonitoringEngine")
        components: dict[str, Any] = {
            "store": active_store,
            "watchlist": None, "claimer": None, "quotas": None,
            "alerts": None, "policy": None, "engine": None,
        }
        if watchlist_cls is not None and active_store is not None:
            try:
                components["watchlist"] = watchlist_cls(active_store)
            except Exception:  # noqa: BLE001
                pass
        if claimer_cls is not None and active_store is not None:
            try:
                components["claimer"] = claimer_cls(
                    active_store, clock=clock, worker_id=worker_id
                )
            except Exception:  # noqa: BLE001
                try:
                    components["claimer"] = claimer_cls(active_store)
                except Exception:  # noqa: BLE001
                    pass
        if quota_cls is not None and active_store is not None:
            try:
                components["quotas"] = quota_cls(active_store, clock=clock)
            except Exception:  # noqa: BLE001
                try:
                    components["quotas"] = quota_cls(active_store)
                except Exception:  # noqa: BLE001
                    pass
        if alert_cls is not None:
            try:
                components["alerts"] = alert_cls(active_store, clock=clock)
            except Exception:  # noqa: BLE001
                try:
                    components["alerts"] = alert_cls(active_store)
                except Exception:  # noqa: BLE001
                    pass
        if policy_cls is not None:
            try:
                components["policy"] = policy_cls()
            except Exception:  # noqa: BLE001
                pass
        if (engine_cls is not None and active_store is not None
                and components["quotas"] is not None and components["policy"] is not None):
            try:
                engine_clock = clock
                if engine_clock is None:
                    clock_cls = _mclass("core.monitoring.schedule", "Clock")
                    engine_clock = clock_cls() if clock_cls is not None else None
                components["engine"] = engine_cls(
                    active_store, components["quotas"], components["policy"], engine_clock
                )
            except Exception:  # noqa: BLE001
                pass
        cached = components
        try:
            setattr(manager, "_die12_components", cached)
        except Exception:  # noqa: BLE001 - lightweight test managers
            pass
    if store is not None or clock is not None or components_worker_changed(cached, worker_id):
        merged = dict(cached)
        if store is not None:
            merged["store"] = store
        if clock is not None:
            for key in ("claimer", "quotas", "alerts"):
                component = merged.get(key)
                if component is not None and getattr(component, "clock", None) is None:
                    try:
                        component.clock = clock
                    except Exception:  # noqa: BLE001
                        pass
        merged["_worker_id"] = worker_id
        return merged
    return cached


def components_worker_changed(cached: dict[str, Any], worker_id: str) -> bool:
    return worker_id != "monitoring-worker" and cached.get("_worker_id") != worker_id


def monitoring_health(manager: Any) -> dict[str, Any]:
    components = monitoring_components(manager)
    states = {key: ("available" if value is not None else "unavailable")
              for key, value in components.items() if not key.startswith("_")}
    required = ("store", "watchlist", "policy", "alerts")
    available = all(states.get(key) == "available" for key in required)
    version_cls = _mclass("core.monitoring.watchlist", "POLICY_VERSION")
    return {
        "available": available,
        "reason": "monitoring_ready" if available else "monitoring_components_unavailable",
        "components": states,
        "automatic_execution_enabled": False,
        "policy_version": str(version_cls) if isinstance(version_cls, str) else None,
    }


def _tenant_filtered(items: list[dict[str, Any]], tenant_id: str) -> list[dict[str, Any]]:
    return [
        item for item in items
        if not item.get("tenant_id")
        or str(item["tenant_id"]) == str(tenant_id)
    ]


def _page(items: list[dict[str, Any]], limit: int, offset: int) -> tuple[list[dict[str, Any]], int | None]:
    cap = max(1, min(int(limit), MONITORING_LIMITS["items"]))
    start = max(0, int(offset))
    page = items[start:start + cap]
    return page, start + cap if len(items) > start + cap else None


def _native_monitoring_store(store: Any) -> bool:
    """True for the durable SQL store, which owns its own item contract."""
    return (
        store is not None
        and not hasattr(store, "save_watchlist_item")
        and hasattr(store, "create_watchlist")
    )


def _watchlist_item_from_store(record: dict[str, Any]) -> dict[str, Any]:
    """Project the durable watchlist row into the item-level API contract."""
    metadata = record.get("metadata")
    metadata = dict(metadata) if isinstance(metadata, Mapping) else {}
    status = str(record.get("status") or "ACTIVE").upper()
    lifecycle = {"PAUSED": "PAUSED", "ARCHIVED": "ARCHIVED"}.get(status, "ACTIVE")
    return {
        "tenant_id": str(record.get("tenant_id") or record.get("organization_id") or ""),
        "item_id": str(record.get("watchlist_id") or record.get("item_id") or ""),
        "entity": str(record.get("name") or record.get("entity") or ""),
        "scope": str(record.get("entity_type") or "DOMAIN"),
        "policy_version": record.get("policy_version"),
        "authorization_state": str(metadata.get("authorization_state") or "UNKNOWN"),
        "lifecycle": lifecycle,
        "creator": str(record.get("created_by_user_id") or metadata.get("creator") or ""),
        "interval": int(metadata.get("interval_seconds") or 3600),
        "reference_profile_id": metadata.get("reference_profile_id"),
        "collection_options": dict(metadata.get("collection_options") or {}),
        "automatic_execution_enabled": False,
    }


async def watchlist_create(
    manager: Any, *, tenant_id: Any, creator: str, payload: Mapping[str, Any]
) -> dict[str, Any]:
    components = monitoring_components(manager)
    service = components.get("watchlist")
    store = components.get("store")
    if _native_monitoring_store(store):
        metadata = {
            "interval_seconds": int(payload.get("interval_seconds", 3600)),
            "authorization_state": str(payload.get("authorization_state", "UNKNOWN")),
            "collection_options": {
                str(key)[:32]: bool(value)
                for key, value in list(dict(payload.get("collection_options") or {}).items())[:12]
            },
            "reference_profile_id": str(payload.get("reference_profile_id") or "")[:128],
            "creator": str(creator)[:128],
        }
        result, error = await _mcall(store, ("create_watchlist",), {
            "tenant_id": str(tenant_id),
            "payload": {
                "name": str(payload.get("entity"))[:255],
                "entity_type": str(payload.get("scope") or "DOMAIN")[:32],
                "items": [{"entity": str(payload.get("entity")),
                           "entity_type": str(payload.get("scope") or "DOMAIN")}],
                "metadata": metadata,
                "created_by_user_id": str(creator),
            },
            "name": str(payload.get("entity"))[:255],
            "entity_type": str(payload.get("scope") or "DOMAIN")[:32],
            "metadata": metadata,
            "created_by_user_id": str(creator),
        })
        if error is not None:
            return {"available": False, "reason": error, "item": None}
        record = _mrecord(result)
        if record is None:
            return {"available": False, "reason": "watchlist_write_unavailable", "item": None}
        return {"available": True, "reason": "watchlist_created",
                "item": _watchlist_item_from_store(record)}
    if service is None or store is None:
        return {"available": False, "reason": "monitoring_components_unavailable", "item": None}
    tenant = str(tenant_id)
    item_id = uuid.uuid4().hex
    fields = dict(payload)
    if "interval_seconds" in fields:
        fields["interval"] = fields.pop("interval_seconds")
    fields.setdefault("creator", str(creator)[:128])
    collection = fields.get("collection_options") or {}
    fields["collection_options"] = {
        str(key)[:32]: bool(value) for key, value in list(collection.items())[:12]
    }
    try:
        item = service.create(
            tenant_id=tenant, item_id=item_id,
            entity=str(fields.pop("entity")), **fields,
        )
    except (ValueError, KeyError) as exc:
        return {"available": False, "reason": str(exc)[:120], "item": None}
    except Exception:  # noqa: BLE001
        logger.exception("Watchlist create failed")
        return {"available": False, "reason": "watchlist_write_failed", "item": None}
    record = _mrecord(item)
    if record is None:
        return {"available": False, "reason": "watchlist_write_unavailable", "item": None}
    return {"available": True, "reason": "watchlist_created", "item": record}


async def watchlist_get(manager: Any, *, tenant_id: Any, item_id: str) -> dict[str, Any]:
    components = monitoring_components(manager)
    store = components.get("store")
    if _native_monitoring_store(store):
        listing = await watchlist_list(manager, tenant_id=tenant_id,
                                       limit=MONITORING_LIMITS["items"], offset=0)
        if not listing.get("available"):
            return {"available": False, "reason": listing["reason"], "item": None}
        match = next((item for item in listing["items"]
                      if str(item.get("item_id")) == str(item_id)), None)
        if match is None:
            return {"available": False, "reason": "watchlist_item_not_found", "item": None}
        return {"available": True, "reason": "watchlist_item_available", "item": match}
    result, error = await _mcall(
        store, ("get_watchlist_item", "get_item"),
        {"tenant_id": str(tenant_id), "item_id": str(item_id)[:128]},
    )
    if error is not None:
        return {"available": False, "reason": error, "item": None}
    record = _mrecord(result)
    if record is None:
        return {"available": False, "reason": "watchlist_item_not_found", "item": None}
    return {"available": True, "reason": "watchlist_item_available", "item": record}


async def watchlist_list(
    manager: Any, *, tenant_id: Any, limit: int, offset: int
) -> dict[str, Any]:
    components = monitoring_components(manager)
    store = components.get("store")
    if _native_monitoring_store(store):
        result, error = await _mcall(
            store, ("list_watchlists",),
            {"tenant_id": str(tenant_id), "limit": MONITORING_LIMITS["items"]},
        )
        if error is not None:
            return {"available": False, "reason": error, "items": [], "next_offset": None}
        items = [
            _watchlist_item_from_store(record)
            for record in _mlist(result, ("items", "records", "watchlists"))
        ]
        items.sort(key=lambda item: (str(item.get("item_id") or ""), str(item.get("entity") or "")))
        page, next_offset = _page(items, limit, offset)
        return {"available": True, "reason": "watchlist_available",
                "items": page, "next_offset": next_offset}
    result, error = await _mcall(
        store, ("list_watchlist_items", "list_items"),
        {"tenant_id": str(tenant_id), "limit": MONITORING_LIMITS["items"], "offset": 0},
    )
    if error is not None:
        return {"available": False, "reason": error, "items": [], "next_offset": None}
    items = sorted(
        _tenant_filtered(_mlist(result), str(tenant_id)),
        key=lambda item: (str(item.get("item_id") or ""), str(item.get("entity") or "")),
    )
    page, next_offset = _page(items, limit, offset)
    return {"available": True, "reason": "watchlist_available",
            "items": page, "next_offset": next_offset}


async def watchlist_transition(
    manager: Any, *, tenant_id: Any, item_id: str, action: str, changes: Mapping[str, Any] | None = None
) -> dict[str, Any]:
    components = monitoring_components(manager)
    service = components.get("watchlist")
    store = components.get("store")
    if _native_monitoring_store(store):
        current = await watchlist_get(manager, tenant_id=tenant_id, item_id=item_id)
        if not current.get("available"):
            return {"available": False, "reason": current["reason"], "item": None}
        item = dict(current["item"] or {})
        if action == "manual":
            activation = dict(changes) if isinstance(changes, Mapping) else {}
            if not activation.get("activation_token") and activation.get("token"):
                activation["activation_token"] = activation["token"]
            reasons: list[str] = []
            if str(item.get("lifecycle") or "ACTIVE").upper() != "ACTIVE":
                reasons.append("ITEM_NOT_ACTIVE")
            if str(item.get("authorization_state") or "UNKNOWN").upper() != "AUTHORIZED":
                reasons.append("AUTHORIZATION_NOT_CONFIRMED")
            token = str(activation.get("activation_token") or "")
            scopes = {str(value).upper() for value in (activation.get("scopes") or ())}
            if not token or (
                "MONITORING:EXECUTE" not in scopes
                and str(item.get("item_id")) not in scopes
                and str(tenant_id) not in scopes
            ):
                reasons.append("EXPLICIT_ACTIVATION_REQUIRED")
            return {"available": True, "reason": "manual_decision_available", "item": {
                "item_id": item.get("item_id"), "entity": item.get("entity"),
                "allowed": not reasons, "reasons": reasons,
                "requested_at": now_utc().isoformat(),
                "policy_version": item.get("policy_version"),
            }}
        updates: dict[str, Any] = {}
        if action == "edit":
            changes = dict(changes or {})
            if changes.get("entity"):
                updates["name"] = str(changes["entity"])[:255]
            if changes.get("scope"):
                updates["metadata"] = {"entity_type": str(changes["scope"])[:32]}
            changes.pop("entity", None)
            changes.pop("scope", None)
            if changes.get("interval_seconds") is not None:
                updates.setdefault("metadata", {})["interval_seconds"] = int(changes["interval_seconds"])
            if changes.get("authorization_state") is not None:
                updates.setdefault("metadata", {})["authorization_state"] = str(changes["authorization_state"])
            if changes.get("collection_options") is not None:
                updates.setdefault("metadata", {})["collection_options"] = dict(changes["collection_options"])
            if changes.get("reference_profile_id") is not None:
                updates.setdefault("metadata", {})["reference_profile_id"] = str(changes["reference_profile_id"])
        elif action in ("pause", "resume", "archive"):
            updates["status"] = {"pause": "PAUSED", "resume": "ACTIVE", "archive": "ARCHIVED"}[action]
        else:
            return {"available": False, "reason": "unsupported_transition", "item": None}
        result, error = await _mcall(store, ("update_watchlist",), {
            "tenant_id": str(tenant_id), "watchlist_id": str(item_id),
            "payload": {"tenant_id": str(tenant_id), "watchlist_id": str(item_id), **updates},
            **updates,
        })
        if error is not None:
            return {"available": False, "reason": error, "item": None}
        record = _mrecord(result)
        if record is None:
            return {"available": False, "reason": "watchlist_write_unavailable", "item": None}
        return {"available": True, "reason": "watchlist_updated",
                "item": _watchlist_item_from_store(record)}
    if service is None:
        return {"available": False, "reason": "monitoring_components_unavailable", "item": None}
    tenant, target = str(tenant_id), str(item_id)[:128]
    try:
        if action == "edit":
            updates = {key: value for key, value in dict(changes or {}).items() if value is not None}
            if "interval_seconds" in updates:
                updates["interval"] = updates.pop("interval_seconds")
            if "collection_options" in updates:
                updates["collection_options"] = {
                    str(key)[:32]: bool(value)
                    for key, value in list((updates["collection_options"] or {}).items())[:12]
                }
            item = service.edit(tenant, target, **updates)
        elif action == "manual":
            context = dict(changes or {})
            if not context.get("activation_token") and context.get("token"):
                context["activation_token"] = context["token"]
            decision = service.manual(tenant, target, context=context)
            record = dict(decision)
            record["reasons"] = list(decision.get("reasons") or ())
            return {"available": True, "reason": "manual_decision_available", "item": record}
        else:
            item = getattr(service, action)(tenant, target)
    except KeyError:
        return {"available": False, "reason": "watchlist_item_not_found", "item": None}
    except ValueError as exc:
        return {"available": False, "reason": str(exc)[:120], "item": None}
    except Exception:  # noqa: BLE001
        logger.exception("Watchlist transition failed")
        return {"available": False, "reason": "watchlist_write_failed", "item": None}
    record = _mrecord(item)
    if record is None:
        return {"available": False, "reason": "watchlist_write_unavailable", "item": None}
    return {"available": True, "reason": "watchlist_updated", "item": record}


async def schedule_configure(
    manager: Any, *, tenant_id: Any, item_id: str, payload: Mapping[str, Any]
) -> dict[str, Any]:
    components = monitoring_components(manager)
    store = components.get("store")
    if _native_monitoring_store(store) and hasattr(store, "create_schedule"):
        result, error = await _mcall(store, ("create_schedule",), {
            "tenant_id": str(tenant_id),
            "payload": {
                "watchlist_id": str(item_id),
                "cadence_seconds": int(payload.get("interval_seconds", 3600)),
                "status": "ACTIVE" if payload.get("enabled") else "PAUSED",
                "next_run_at": payload.get("next_due_at"),
                "metadata": {"item_id": str(item_id)},
            },
            "watchlist_id": str(item_id),
            "cadence_seconds": int(payload.get("interval_seconds", 3600)),
            "status": "ACTIVE" if payload.get("enabled") else "PAUSED",
            "next_run_at": payload.get("next_due_at"),
        })
        if error is not None:
            return {"available": False, "reason": error, "schedule": None}
        record = _mrecord(result)
        return {"available": True, "reason": "schedule_saved",
                "schedule": record or {"watchlist_id": str(item_id)}}
    schedule_cls = _mclass("core.monitoring.schedule", "MonitoringSchedule")
    tenant, target = str(tenant_id), str(item_id)[:128]
    existing, error = await _mcall(
        store, ("get_schedule", "get_monitoring_schedule"),
        {"tenant_id": tenant, "item_id": target},
    )
    base = _mrecord(existing) if error is None and existing is not None else {}
    base = dict(base or {})
    base.update({
        "tenant_id": tenant,
        "item_id": target,
        "schedule_id": str(base.get("schedule_id") or uuid.uuid4().hex)[:128],
        "interval": int(payload.get("interval_seconds", 3600)),
        "enabled": bool(payload.get("enabled", False)),
    })
    if payload.get("next_due_at"):
        base["next_due_at"] = str(payload["next_due_at"])[:64]
    if schedule_cls is not None:
        try:
            base = _mrecord(schedule_cls.from_mapping(base)) or base
        except Exception:  # noqa: BLE001
            pass
    result, error = await _mcall(
        store, ("save_schedule", "put_schedule", "upsert_schedule"),
        {"tenant_id": tenant, "item_id": target, "schedule": base, "payload": base},
    )
    if error is not None:
        return {"available": False, "reason": error, "schedule": None}
    record = _mrecord(result) or base
    return {"available": True, "reason": "schedule_saved", "schedule": record}


async def schedule_get(manager: Any, *, tenant_id: Any, item_id: str) -> dict[str, Any]:
    components = monitoring_components(manager)
    result, error = await _mcall(
        components.get("store"), ("get_schedule", "get_monitoring_schedule"),
        {"tenant_id": str(tenant_id), "item_id": str(item_id)[:128]},
    )
    if error is not None:
        return {"available": False, "reason": error, "schedule": None}
    record = _mrecord(result)
    if record is None:
        return {"available": False, "reason": "schedule_not_found", "schedule": None}
    return {"available": True, "reason": "schedule_available", "schedule": record}


async def job_status(manager: Any, *, tenant_id: Any, job_id: str) -> dict[str, Any]:
    components = monitoring_components(manager)
    result, error = await _mcall(
        components.get("store"), ("get_job", "get_monitoring_job", "job_status"),
        {"tenant_id": str(tenant_id), "job_id": str(job_id)[:128]},
    )
    if error is not None:
        return {"available": False, "reason": error, "job": None}
    record = _mrecord(result)
    if record is None:
        return {"available": False, "reason": "job_not_found", "job": None}
    return {"available": True, "reason": "job_available", "job": record}


async def job_history(
    manager: Any, *, tenant_id: Any, limit: int, offset: int,
    item_id: str | None = None,
) -> dict[str, Any]:
    components = monitoring_components(manager)
    payload = {
        "tenant_id": str(tenant_id), "limit": MONITORING_LIMITS["jobs"], "offset": 0,
        "item_id": str(item_id)[:128] if item_id else None,
    }
    result, error = await _mcall(
        components.get("store"),
        ("list_jobs", "list_job_history", "job_history", "list_monitoring_jobs"),
        payload,
    )
    if error is not None:
        return {"available": False, "reason": error, "items": [], "next_offset": None}
    items = sorted(
        _tenant_filtered(_mlist(result, ("jobs", "items", "records")), str(tenant_id)),
        key=lambda item: (str(item.get("due_at") or item.get("created_at") or ""),
                          str(item.get("job_id") or "")),
        reverse=True,
    )
    if item_id:
        items = [item for item in items if str(item.get("item_id") or "") == str(item_id)]
    page, next_offset = _page(items, limit, offset)
    return {"available": True, "reason": "job_history_available",
            "items": page, "next_offset": next_offset}


def _alert_from_record(record: dict[str, Any]) -> dict[str, Any]:
    alert = dict(record)
    alert.setdefault("alert_id", str(
        record.get("fingerprint") or record.get("occurrence_id")
        or record.get("alert_id") or ""
    )[:128])
    alert.setdefault("status", str(record.get("state") or record.get("status") or "OPEN")[:32])
    alert.setdefault("kind", str(
        record.get("event_type") or record.get("family") or record.get("rule") or ""
    )[:64])
    alert.setdefault("reason_code", str(
        record.get("rule_ids") or record.get("reason_code") or record.get("rule") or ""
    )[:160])
    alert.setdefault("created_at", record.get("created_at") or record.get("first_seen_at"))
    alert.setdefault("acknowledged_at", record.get("ack_at") or record.get("acknowledged_at"))
    alert.setdefault("acknowledged_by", record.get("ack_user_id") or record.get("acknowledged_by"))
    refs = record.get("evidence_refs") or (
        [record["evidence_ref"]] if record.get("evidence_ref") else []
    )
    alert["evidence_refs"] = [str(ref)[:128] for ref in (refs or ())[:20]]
    return alert


async def alert_inbox(
    manager: Any, *, tenant_id: Any, limit: int, offset: int
) -> dict[str, Any]:
    components = monitoring_components(manager)
    result, error = await _mcall(
        components.get("store"), ("list_alerts", "get_alerts", "list_alert_occurrences"),
        {"tenant_id": str(tenant_id), "limit": MONITORING_LIMITS["alerts"], "offset": 0},
    )
    if error is not None:
        return {"available": False, "reason": error, "items": [], "next_offset": None}
    alerts = [
        _alert_from_record(record)
        for record in _tenant_filtered(_mlist(result, ("alerts", "items", "occurrences")), str(tenant_id))
    ]
    alerts.sort(key=lambda item: (str(item.get("created_at") or item.get("observed_at") or ""),
                                  str(item.get("alert_id") or "")), reverse=True)
    page, next_offset = _page(alerts, limit, offset)
    return {"available": True, "reason": "alert_inbox_available",
            "items": page, "next_offset": next_offset}


async def alert_detail(manager: Any, *, tenant_id: Any, alert_id: str) -> dict[str, Any]:
    inbox = await alert_inbox(manager, tenant_id=tenant_id,
                              limit=MONITORING_LIMITS["alerts"], offset=0)
    if not inbox.get("available"):
        return {"available": False, "reason": inbox["reason"], "alert": None}
    match = next(
        (item for item in inbox["items"]
         if alert_id in {item.get("alert_id"), item.get("fingerprint"), item.get("occurrence_id")}),
        None,
    )
    if match is None:
        return {"available": False, "reason": "alert_not_found", "alert": None}
    alert = dict(match)
    alert["temporal"] = list(match.get("temporal") or match.get("changes") or [])[:20]
    alert["relationships"] = list(
        match.get("relationships") or match.get("associations") or []
    )[:20]
    alert["restrictions"] = [
        str(value)[:64] for value in (match.get("restrictions") or [])[:12]
    ]
    alert["enforcement"] = "SHADOW_EXPERIMENTAL"
    return {"available": True, "reason": "alert_available", "alert": alert}


async def alert_acknowledge(
    manager: Any, *, tenant_id: Any, alert_id: str, actor: str
) -> dict[str, Any]:
    components = monitoring_components(manager)
    detail = await alert_detail(manager, tenant_id=tenant_id, alert_id=alert_id)
    alert = detail.get("alert")
    if alert is None:
        return {"available": False, "reason": detail.get("reason", "alert_not_found"),
                "acknowledged": False}
    fingerprint = str(alert.get("fingerprint") or alert.get("alert_id"))[:128]
    result, error = await _mcall(
        components.get("store"), ("acknowledge_alert", "mark_alert_acknowledged"),
        {"tenant_id": str(tenant_id), "fingerprint": fingerprint,
         "alert_id": fingerprint, "occurrence_id": fingerprint,
         "actor": str(actor)[:128]},
    )
    if error is not None:
        lifecycle = components.get("alerts")
        if lifecycle is None:
            return {"available": False, "reason": error, "acknowledged": False}
        try:
            context = {
                "tenant_id": str(tenant_id), "entity": alert.get("entity") or "",
                "event_type": alert.get("event_type") or "",
                "policy_version": alert.get("policy_version") or "",
                "actor": str(actor)[:128], "observed_at": now_utc().isoformat(),
            }
            result = lifecycle.acknowledge(fingerprint, context=context)
            error = None if result is not None else "alert_not_found"
        except Exception:  # noqa: BLE001
            logger.exception("Alert acknowledgement failed")
            return {"available": False, "reason": "alert_ack_failed", "acknowledged": False}
    if error is not None:
        return {"available": False, "reason": error, "acknowledged": False}
    record = _mrecord(result) or {}
    return {
        "available": True, "reason": "alert_acknowledged", "acknowledged": True,
        "alert_id": fingerprint,
        "acknowledged_by": str(record.get("acknowledged_by") or actor)[:128],
        "acknowledged_at": record.get("acknowledged_at") or now_utc().isoformat(),
    }


async def alert_links(manager: Any, *, tenant_id: Any, alert_id: str) -> dict[str, Any]:
    detail = await alert_detail(manager, tenant_id=tenant_id, alert_id=alert_id)
    alert = detail.get("alert")
    if alert is None:
        return {"available": False, "reason": detail.get("reason", "alert_not_found"), "links": []}
    links: list[dict[str, Any]] = []
    for key in ("investigation_id", "scan_id", "inspection_id"):
        identifier = alert.get(key)
        if not identifier:
            continue
        path = (f"/api/scan/{identifier}/status" if key == "scan_id"
                else f"/api/durable/investigations/{identifier}/evidence")
        links.append({"kind": key, "path": path, "tenant_scoped": True})
        if len(links) >= MONITORING_LIMITS["links"]:
            break
    return {"available": True, "reason": "alert_links_available",
            "alert_id": alert.get("alert_id"), "links": links}


async def monitoring_history(
    manager: Any, *, tenant_id: Any, limit: int, offset: int
) -> dict[str, Any]:
    components = monitoring_components(manager)
    store = components.get("store")
    if _native_monitoring_store(store) and hasattr(store, "alert_history"):
        result, error = await _mcall(store, ("alert_history",), {
            "tenant_id": str(tenant_id), "limit": MONITORING_LIMITS["history"],
        })
        if error is not None:
            return {"available": False, "reason": error, "items": [], "next_offset": None}
        payload = result if isinstance(result, Mapping) else {}
        records = _mlist(payload.get("audit") if isinstance(payload, Mapping) else None)
        items = []
        for record in records:
            event = dict(record)
            event.setdefault("event_id", str(record.get("audit_id") or "")[:128])
            event.setdefault("created_at", record.get("created_at"))
            event.setdefault("event_type", str(record.get("event_type") or "")[:64])
            category = str(record.get("event_type") or "")
            event["category"] = (
                "security" if category.startswith("monitoring.alert_") else "operational"
            )
            items.append(event)
        items.sort(key=lambda item: (str(item.get("created_at") or ""),
                                     str(item.get("event_id") or "")), reverse=True)
        page, next_offset = _page(items, limit, offset)
        return {"available": True, "reason": "monitoring_history_available",
                "items": page, "next_offset": next_offset}
    result, error = await _mcall(
        components.get("store"),
        ("list_monitoring_history", "monitoring_history", "list_history", "list_events"),
        {"tenant_id": str(tenant_id), "limit": MONITORING_LIMITS["history"], "offset": 0},
    )
    if error is not None:
        return {"available": False, "reason": error, "items": [], "next_offset": None}
    items = sorted(
        _tenant_filtered(_mlist(result, ("events", "items", "history")), str(tenant_id)),
        key=lambda item: (str(item.get("created_at") or item.get("observed_at") or ""),
                          str(item.get("event_id") or "")),
        reverse=True,
    )
    page, next_offset = _page(items, limit, offset)
    return {"available": True, "reason": "monitoring_history_available",
            "items": page, "next_offset": next_offset}


async def verify_monitoring_target(
    manager: Any, *, tenant_id: Any, item_id: str, activation: Mapping[str, Any] | None
) -> dict[str, Any]:
    """Re-check authorization, lifecycle and explicit activation at execution time."""
    components = monitoring_components(manager)
    store = components.get("store")
    tenant = str(tenant_id)
    target = str(item_id)[:128]
    raw, error = await _mcall(
        store, ("get_watchlist_item", "get_item"),
        {"tenant_id": tenant, "item_id": target},
    )
    if error is not None or raw is None:
        return {"allowed": False, "reason": error or "watchlist_item_not_found", "item": None}
    item = _mrecord(raw) or {}
    if str(item.get("tenant_id") or tenant) != tenant:
        return {"allowed": False, "reason": "tenant_mismatch", "item": None}
    reasons: list[str] = []
    if str(item.get("lifecycle") or "ACTIVE").upper() != "ACTIVE":
        reasons.append("ITEM_NOT_ACTIVE")
    if str(item.get("authorization_state") or "UNKNOWN").upper() != "AUTHORIZED":
        reasons.append("AUTHORIZATION_NOT_CONFIRMED")
    token = ""
    if isinstance(activation, Mapping):
        token = str(activation.get("activation_token") or activation.get("token") or "").strip()
    if not token:
        reasons.append("EXPLICIT_ACTIVATION_REQUIRED")
    else:
        scopes = {str(value).upper() for value in (activation.get("scopes") or ())}
        if "MONITORING:EXECUTE" not in scopes and tenant not in scopes:
            reasons.append("ACTIVATION_SCOPE_MISMATCH")
    return {
        "allowed": not reasons, "reason": "verified" if not reasons else ";".join(reasons),
        "item": item,
    }


async def evaluate_monitoring_alerts(
    manager: Any, *, tenant_id: Any, item_id: str, entity: str,
    previous_observations: Iterable[Any], current_observations: Iterable[Any],
    context: Mapping[str, Any] | None,
) -> dict[str, Any]:
    """Evaluate policy on observations already collected by the investigation.

    No collection, provider request, re-scoring or cluster-size inference occurs
    here. A missing policy/lifecycle/store produces explicit unavailability and
    never an alert.
    """
    components = monitoring_components(manager)
    policy = components.get("policy")
    lifecycle = components.get("alerts")
    store = components.get("store")
    if policy is None or lifecycle is None or store is None:
        return {"available": False, "reason": "alert_components_unavailable", "alerts": []}
    ctx = dict(context or {})
    ctx.setdefault("tenant_id", str(tenant_id))
    ctx.setdefault("entity", str(entity)[:253])
    ctx.setdefault("policy_version", str(getattr(policy, "version", "") or ""))
    previous = [_mrecord(value) or {} for value in list(previous_observations or ())[:MONITORING_LIMITS["evidence"]]]
    current = [_mrecord(value) or {} for value in list(current_observations or ())[:MONITORING_LIMITS["evidence"]]]
    engine = components.get("engine")
    occurrences: list[dict[str, Any]] = []
    try:
        if engine is not None:
            recorded = engine.evaluate_alerts(previous, current, context=ctx) or ()
        else:
            candidates = list(policy.evaluate(previous, current, context=ctx) or ())
            recorded = [
                lifecycle.record(candidate, context=ctx)
                for candidate in candidates[:MONITORING_LIMITS["alerts"]]
            ]
    except Exception:  # noqa: BLE001
        logger.exception("Alert policy evaluation failed")
        return {"available": False, "reason": "alert_policy_unavailable", "alerts": []}
    persisted: list[dict[str, Any]] = []
    for occurrence in list(recorded)[:MONITORING_LIMITS["alerts"]]:
        record = _mrecord(occurrence)
        if record is None:
            continue
        # AlertLifecycle keeps a deterministic in-memory transition state;
        # durable alert rows are written through the async monitoring store.
        digest = str(record.get("fingerprint") or "").lower()
        if len(digest) == 64 and all(ch in "0123456789abcdef" for ch in digest):
            condition, error = await _invoke(store, ("upsert_alert_condition",), {
                "tenant_id": str(record.get("tenant_id") or tenant_id),
                "fingerprint": digest,
                "policy_version": str(
                    record.get("policy_version") or getattr(policy, "version", "v1")
                ),
                "rule": {
                    "event_type": str(record.get("event_type") or ""),
                    "family": str(record.get("family") or ""),
                },
                "name": str(record.get("event_type") or "alert")[:120],
                "severity": str(record.get("severity_category") or "informational"),
                "metadata": {
                    "rule_ids": list(record.get("rule_ids") or ())[:16],
                    "uncertainty": list(record.get("uncertainty") or ())[:16],
                },
            })
            if error is None and condition is not None:
                condition_id = _opaque_id(condition)
                if condition_id:
                    await _invoke(store, ("record_alert_occurrence",), {
                        "tenant_id": str(record.get("tenant_id") or tenant_id),
                        "condition_id": condition_id,
                        "entity": str(record.get("entity") or entity)[:512],
                        "occurrence_key": str(record.get("occurrence_id") or digest)[:128],
                        "severity": str(record.get("severity_category") or "informational"),
                        "evidence_ref": list(record.get("evidence_refs") or ())[:8],
                        "first_seen_at": record.get("observed_at"),
                        "last_seen_at": record.get("observed_at"),
                        "detail": {
                            "state": str(record.get("state") or ""),
                            "summary": str(record.get("summary") or "")[:400],
                            "policy_version": str(record.get("policy_version") or ""),
                        },
                    })
        occurrences.append(_alert_from_record(record))
    return {
        "available": True,
        "reason": "alerts_evaluated" if occurrences else "no_alert_candidates",
        "alerts": occurrences,
        "evaluated_observations": len(current),
    }


async def record_monitoring_history(
    manager: Any, *, tenant_id: Any, event_type: str,
    category: str, detail: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Append a bounded monitoring event; operational failures stay operational."""
    components = monitoring_components(manager)
    store = components.get("store")
    category = "security" if category == "security" else "operational"
    event = {
        "tenant_id": str(tenant_id), "event_type": str(event_type)[:64],
        "category": category, "created_at": now_utc().isoformat(),
        "detail": {str(key)[:32]: _safe_value(value)
                   for key, value in list(dict(detail or {}).items())[:12]},
    }
    result, error = await _mcall(
        store, ("append_monitoring_history", "record_monitoring_event", "append_history"),
        {"tenant_id": str(tenant_id), "event": event, "payload": event},
    )
    if error is not None:
        return {"available": False, "reason": error, "event": None}
    return {"available": True, "reason": "history_recorded",
            "event": _mrecord(result) or event}
