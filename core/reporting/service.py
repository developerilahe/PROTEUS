"""Load reports from persisted tenant evidence, never from request payloads."""
from __future__ import annotations

import re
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


# Keys whose values must never be reproduced in a customer-facing PDF.
_SENSITIVE_PDF_KEY = re.compile(
    r"pass|secret|token|credential|authoriz|cookie|api[_-]?key|private|session", re.I
)


def _pdf_fact(value) -> str:
    """Serialize one evidence field for print without unbounded payloads."""
    if isinstance(value, dict):
        return "; ".join(
            f"{str(k).replace('_', ' ').title()}: {_pdf_fact(v)}"
            for k, v in value.items() if not _SENSITIVE_PDF_KEY.search(str(k))
        )
    if isinstance(value, list):
        return "; ".join(_pdf_fact(v) for v in value)
    return str(value)[:120]


async def ai_report_evidence(db, org, investigation_id, refs, *, max_items=MAX_RECORDS):
    """Tenant-scoped, export-policy-checked evidence for an AI report PDF.

    Snapshot IDs are digests, not stored documents, so the appendix is rebuilt
    from the durable observations cited by the persisted narrative. Every row
    passes the same ``eligible()`` export gate used by other report formats;
    ineligible rows are omitted rather than weakening the gate.
    """
    refs = [str(r) for r in (refs or []) if isinstance(r, str) and r.strip()][:max_items]
    if not refs:
        return []
    rows = (await db.execute(text(
        "SELECT * FROM evidence_observations WHERE organization_id=:org "
        "AND investigation_id=:investigation AND identity_digest=ANY(CAST(:refs AS text[])) "
        "ORDER BY source_observed_at DESC, identity_digest LIMIT :lim"),
        {"org": str(org), "investigation": str(investigation_id),
         "refs": refs, "lim": max_items},
    )).mappings().all()
    out = []
    for row in rows:
        record = dict(row)
        try:
            # Reuse the established export gate including artifact lifecycle.
            await evidence_by_refs(db, org, [record["identity_digest"]])
        except DeliveryPolicyError:
            continue
        outcome = record.get("outcome") or {}
        freshness = record.get("freshness") or {}
        if not isinstance(outcome, dict):
            outcome = {}
        if not isinstance(freshness, dict):
            freshness = {}
        state = outcome.get("state") or freshness.get("state") or "UNAVAILABLE"
        payload = record.get("payload") or {}
        facts = {}
        if isinstance(payload, dict):
            for key, value in list(payload.items())[:10]:
                name = str(key)[:48]
                if not name or _SENSITIVE_PDF_KEY.search(name):
                    continue
                facts[name] = _pdf_fact(value)
        out.append({
            "evidence_id": record["identity_digest"],
            "section": str(record.get("observation_type") or record.get("scope") or "observation"),
            "state": str(state).upper(),
            "source": str(record.get("source") or "unknown"),
            "observed_at": record.get("source_observed_at"),
            "facts": facts or {"note": "No printable observation fields were available."},
        })
    return out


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
