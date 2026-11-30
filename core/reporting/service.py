"""Load reports from persisted tenant evidence, never from request payloads."""
from __future__ import annotations

import uuid
from dataclasses import asdict

from sqlalchemy import text

from core.cases.service import CaseService
from core.integrations.protocol import DeliveryPolicyError
from core.reporting.formats import MAX_RECORDS, build_report, eligible
from persistence.case_store import CaseStore
from persistence.integration_store import IntegrationStore


async def evidence_by_refs(db, org, refs, *, lock=False):
    if not refs or len(refs) > MAX_RECORDS:
        raise DeliveryPolicyError("missing_or_excessive_evidence")
    rows = (await db.execute(text(
        "SELECT * FROM evidence_observations WHERE organization_id=:org "
        "AND identity_digest=ANY(CAST(:refs AS text[])) ORDER BY identity_digest "
        + ("FOR SHARE" if lock else "")),
        {"org": org, "refs": list(refs)})).mappings().all()
    if len(rows) != len(set(refs)):
        raise DeliveryPolicyError("evidence_unavailable")
    records = [dict(row) for row in rows]
    for record in records:
        eligible(record, str(org))
        for ref in record.get("artifact_refs") or []:
            if not isinstance(ref, str):
                raise DeliveryPolicyError("artifact_reference_unknown")
            artifact = (await db.execute(text(
                "SELECT retention_status,retention_until,restrictions FROM intel_artifacts "
                "WHERE organization_id=:org AND artifact_id=:id"),
                {"org": org, "id": uuid.UUID(ref)})).mappings().first()
            if not artifact or artifact["retention_status"] != "ACTIVE" or artifact["restrictions"]:
                raise DeliveryPolicyError("artifact_not_exportable")
            from datetime import datetime, timezone
            if artifact["retention_until"] and artifact["retention_until"] <= datetime.now(timezone.utc):
                raise DeliveryPolicyError("artifact_expired")
    return records


async def load_report(db, org, actor, kind, source_id):
    org, source_id = uuid.UUID(str(org)), uuid.UUID(str(source_id))
    await IntegrationStore(db, org, actor).bind()
    analyst, missing = {}, []
    if kind == "case":
        service = CaseService(CaseStore(db))
        record = await service.store.get_case(org, source_id, user=actor)
        analyst = {key: value for key, value in asdict(record).items()
                   if key in ("title", "description", "status", "priority", "disposition",
                              "justification", "version", "creator_user_id", "assignee_user_id",
                              "created_at", "updated_at", "closed_at")}
        links = (await db.execute(text(
            "SELECT evidence_kind,evidence_ref FROM analyst_case_evidence "
            "WHERE organization_id=:org AND case_id=:id LIMIT 101"),
            {"org": org, "id": source_id})).mappings().all()
        refs = [item["evidence_ref"] for item in links if item["evidence_kind"] == "observation"]
        missing = [f"LINK_REQUIRES_SEPARATE_REPORT:{item['evidence_kind']}"
                   for item in links if item["evidence_kind"] != "observation"]
        if len(links) > MAX_RECORDS:
            raise DeliveryPolicyError("report_bounds")
    elif kind == "monitoring":
        occurrence = (await db.execute(text(
            "SELECT observation_digest FROM alert_occurrences "
            "WHERE organization_id=:org AND occurrence_id=:id"),
            {"org": org, "id": source_id})).mappings().first()
        if not occurrence:
            raise DeliveryPolicyError("source_not_found")
        refs = [occurrence["observation_digest"]] if occurrence["observation_digest"] else []
    else:
        scan = await db.scalar(text(
            "SELECT id FROM scans WHERE organization_id=:org AND id=:id AND status='completed'"),
            {"org": org, "id": source_id})
        if not scan:
            raise DeliveryPolicyError("source_not_found")
        refs = list((await db.execute(text(
            "SELECT identity_digest FROM evidence_observations WHERE organization_id=:org "
            "AND investigation_id=:id ORDER BY source_observed_at,identity_digest LIMIT 101"),
            {"org": org, "id": source_id})).scalars())
    records = await evidence_by_refs(db, org, refs) if refs else []
    return build_report(str(org), kind, str(source_id), records, analyst=analyst, missing=missing)
