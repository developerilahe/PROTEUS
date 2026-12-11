"""Frozen report evidence, captured server-side; export never refreshes facts."""
from __future__ import annotations

import base64
import hashlib
import json
import re
from collections.abc import Mapping
from copy import deepcopy
from datetime import datetime, timezone

from fastapi import HTTPException
from sqlalchemy import select, text

from core.reporting.formats import eligible
from core.integrations.protocol import DeliveryPolicyError
from db.models import AiReportVersion

MAX_CONTENT_BYTES = 250_000
SECRET = re.compile(r"password|secret|token|credential|authorization|cookie|api.?key|storage_key", re.I)


def safe(value):
    if isinstance(value, dict):
        return {str(k): safe(v) for k, v in value.items() if not SECRET.search(str(k))}
    if isinstance(value, (list, tuple)):
        return [safe(v) for v in value]
    if isinstance(value, str):
        value = re.sub(r"(?i)(?:bearer\s+\S+|(?:postgres(?:ql)?|redis)://\S+)",
                       "[redacted]", value)
        return re.sub(r"(?i)((?:api[_-]?key|access_token|password|secret)\s*[=:]\s*)[^\s&;,]+",
                      r"\1[redacted]", value)
    return value


def bounded(value):
    value = safe(value)
    if len(json.dumps(value, default=str, ensure_ascii=False).encode()) > MAX_CONTENT_BYTES:
        raise HTTPException(422, "Report content exceeds the export limit")
    return json.loads(json.dumps(value, default=str))


async def source_rows(db, org, investigation):
    return [dict(r) for r in (await db.execute(text(
        "SELECT * FROM evidence_observations WHERE organization_id=:org "
        "AND investigation_id=:inv AND lifecycle_status='ACTIVE' ORDER BY identity_digest"
    ), {"org": org, "inv": investigation})).mappings()]


async def revision(db, org, investigation):
    return source_digest(await source_rows(db, org, investigation))


def source_digest(rows):
    return hashlib.sha256(json.dumps([
        (r["identity_digest"], r["content_fingerprint"], r["source_observed_at"],
         r["freshness"], r["restrictions"], r["retention_until"])
        for r in rows
    ], default=str, sort_keys=True).encode()).hexdigest()


async def capture(db, report, *, package=None, provider=None):
    observations, screenshots = [], []
    rows = await source_rows(db, report.organization_id, report.investigation_id)
    for record in rows:
        try:
            eligible(record, str(report.organization_id))
        except DeliveryPolicyError:
            continue
        freshness = record.get("freshness") or {}
        observations.append({
            "evidence_id": record["identity_digest"],
            "section": record["observation_type"],
            "state": freshness.get("state", "AVAILABLE"),
            "source": record["source"],
            "observed_at": str(record["source_observed_at"]),
            "collected_at": str(record["collected_at"]),
            "facts": safe(record["payload"]),
        })
        for artifact_id in record["artifact_refs"] or []:
            artifact = (await db.execute(text(
                "SELECT artifact_id,sha256,media_type,created_at FROM intel_artifacts "
                "WHERE organization_id=:org AND artifact_id=CAST(:id AS uuid) "
                "AND retention_status='ACTIVE' AND restrictions='[]'::jsonb "
                "AND (retention_until IS NULL OR retention_until>now())"
            ), {"org": report.organization_id, "id": str(artifact_id)})).mappings().first()
            if artifact and artifact["media_type"] in ("image/png", "image/jpeg"):
                screenshots.append({
                    "artifact_id": str(artifact["artifact_id"]), "sha256": artifact["sha256"],
                    "evidence_id": record["identity_digest"],
                    "collected_at": str(record["collected_at"]),
                    "caption": "Stored investigation screenshot",
                })
    # DEMO-03: merge durable rows with eligible evidence-package items.
    # Durable observations remain authoritative when present, but embedded
    # package evidence must not be silently discarded merely because durable
    # rows exist. Duplicates represented in both sources are deduplicated by
    # evidence id and by embedded observation id/fingerprint.
    if package is not None:
        known_ids = {row["evidence_id"] for row in observations}
        known_obs_ids = set()
        for row in observations:
            facts = row.get("facts")
            if isinstance(facts, dict):
                normalized = facts.get("normalized") if isinstance(facts.get("normalized"), dict) else facts
                for key in ("observation_id", "fingerprint", "id"):
                    value = normalized.get(key) if isinstance(normalized, dict) else None
                    if value:
                        known_obs_ids.add(str(value))
        for item in package.items:
            if item.evidence_id in known_ids:
                continue
            suffix = str(item.evidence_id).rsplit(":", 1)[-1]
            item_facts = dict(item.facts or {})
            embedded_ids = {
                str(item_facts.get(k)) for k in ("observation_id", "fingerprint", "id")
                if item_facts.get(k)
            }
            if suffix in known_obs_ids or embedded_ids & known_obs_ids:
                continue
            observations.append({
                "evidence_id": item.evidence_id,
                "section": str(item_facts.get("evidence_type") or item.section),
                "state": item.state,
                "source": item.source,
                "observed_at": item.observed_at,
                "collected_at": item.observed_at,
                "facts": safe(item_facts),
                "data_provenance": item.data_provenance,
                "snapshot_source": "evidence_package",
            })
    old = report.snapshot or {}
    snap = bounded({
        "schema": 1, "organization_id": str(report.organization_id),
        "synthetic": old.get("synthetic", bool(getattr(package, "synthetic_only", False))),
        "investigation_id": str(report.investigation_id),
        "domain": package.domain if package else old.get("domain", ""),
        "brand": package.monitored_brand if package else old.get("brand", ""),
        "evidence": observations, "screenshots": screenshots,
        "authoritative_assessment": [e for e in observations if e["section"] in ("verdict", "assessment")],
        "original_narrative": old.get("original_narrative", report.narrative if package is not None else None),
        "ai_evidence": [dict(evidence_id=i.evidence_id, section=i.section,
                             state=i.state, facts=dict(i.facts), source=i.source,
                             data_provenance=i.data_provenance,
                             observed_at=i.observed_at) for i in package.items] if package else old.get("ai_evidence", []),
        "provider": provider or old.get("provider", "Not recorded"),
        "context_truncation": (
            dict(getattr(package, "context_truncation", {}) or {})
            if package is not None else old.get("context_truncation", {})
        ),
        "requested_model": report.model_id, "returned_model": old.get("returned_model"),
        "captured_at": datetime.now(timezone.utc).isoformat(),
        "source_revision": source_digest(rows),
    })
    report.snapshot = snap
    report.evidence_snapshot_id = hashlib.sha256(json.dumps(snap, sort_keys=True).encode()).hexdigest()


def append_version(db, report, actor):
    snapshot = deepcopy(report.snapshot)
    if snapshot:
        snapshot["title"] = report.title
        snapshot["status"] = report.status
        snapshot["author_id"] = str(actor)
        snapshot["version"] = report.version
        snapshot["narrative"] = deepcopy(report.narrative)
        report.snapshot = snapshot
        report.evidence_snapshot_id = hashlib.sha256(
            json.dumps(snapshot, sort_keys=True).encode()).hexdigest()
    db.add(AiReportVersion(
        report_id=report.id, organization_id=report.organization_id,
        version=report.version, narrative=deepcopy(report.narrative),
        validated_claims=report.validated_claims, rejected_claims=report.rejected_claims,
        model_id=report.model_id, model_label=report.model_label,
        prompt_version=report.prompt_version, evidence_snapshot_id=report.evidence_snapshot_id,
        generated_at=report.generated_at, created_by_user_id=actor, snapshot=snapshot,
    ))


async def selected(db, report, number):
    row = await db.scalar(select(AiReportVersion).where(
        AiReportVersion.report_id == report.id,
        AiReportVersion.organization_id == report.organization_id,
        AiReportVersion.version == number,
    ))
    if row is None:
        raise HTTPException(404, "Report version not found")
    return row


def verify_snapshot(snapshot, digest, narrative):
    if snapshot is None:
        return
    actual = hashlib.sha256(json.dumps(snapshot, sort_keys=True).encode()).hexdigest()
    if actual != digest or snapshot.get("narrative") != narrative:
        raise HTTPException(409, "Report snapshot integrity check failed")


async def check_export(db, org, investigation, evidence, snapshot=None):
    package_ids = {
        str(item.get("evidence_id") or "")
        for item in ((snapshot or {}).get("ai_evidence") or [])
        if isinstance(item, Mapping)
    }
    for item in evidence:
        row = (await db.execute(text(
            "SELECT * FROM evidence_observations WHERE organization_id=:org "
            "AND investigation_id=:inv AND identity_digest=:ref"
        ), {"org": org, "inv": investigation, "ref": item["evidence_id"]})).mappings().first()
        if not row:
            # DEMO-02: package-sourced snapshot evidence was captured from the
            # frozen, integrity-verified snapshot itself; its presence in
            # ai_evidence is the revalidation (no live substitution).
            if str(item.get("evidence_id") or "") in package_ids:
                continue
            raise DeliveryPolicyError("snapshot_evidence_unavailable")
        eligible(dict(row), str(org))


async def screenshot_bytes(manager, db, org, investigation, ref):
    """Recheck live retention/ownership, then use the authorized artifact store."""
    from persistence.service import get_historical_artifact, _reference_permission
    from core.providers.enforcement import DownstreamOperation
    try:
        row = (await db.execute(text(
            "SELECT * FROM evidence_observations WHERE organization_id=:org "
            "AND investigation_id=:inv AND identity_digest=:ref"
        ), {"org": org, "inv": investigation, "ref": ref["evidence_id"]})).mappings().first()
        if not row or ref["artifact_id"] not in (row["artifact_refs"] or []):
            return None
        eligible(dict(row), str(org))
        artifact = (await db.execute(text(
            "SELECT * FROM intel_artifacts WHERE organization_id=:org "
            "AND artifact_id=CAST(:id AS uuid) AND retention_status='ACTIVE' "
            "AND restrictions='[]'::jsonb AND (retention_until IS NULL OR retention_until>now())"
        ), {"org": org, "id": ref["artifact_id"]})).mappings().first()
        if not artifact or artifact["sha256"] != ref["sha256"] or artifact["byte_length"] > 8_000_000:
            return None
        if not _reference_permission(dict(artifact), DownstreamOperation.EXPORT, tenant_id=str(org))[0]:
            return None
        result = await get_historical_artifact(manager, organization_id=org,
                                              artifact_id=ref["artifact_id"], tenant_id=str(org))
        if not result.get("available"):
            return None
        content = base64.b64decode(result.get("content_base64") or "", validate=True)
        if len(content) > 8_000_000 or hashlib.sha256(content).hexdigest() != ref["sha256"]:
            return None
        return content
    except (DeliveryPolicyError, ValueError, KeyError):
        return None
