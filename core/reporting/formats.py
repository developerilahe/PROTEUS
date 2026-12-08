"""Bounded deterministic report formats. No HTML, asset loading or network I/O."""
from __future__ import annotations

import csv
import hashlib
import io
import json
import textwrap
import uuid
from datetime import datetime, timezone

from core.exporters import _json_default
from core.integrations.protocol import DeliveryPolicyError, MAX_PAYLOAD_BYTES
from core.providers.enforcement import DownstreamOperation
from core.providers.policy import ProviderPolicyRegistry
from persistence.service import _reference_permission

MAX_RECORDS = 100
KINDS = frozenset({"investigation", "case", "monitoring", "history", "relationship",
                   "executive", "technical"})


def canonical(value) -> bytes:
    data = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                      allow_nan=False, default=_json_default).encode("utf-8")
    if len(data) > MAX_PAYLOAD_BYTES:
        raise DeliveryPolicyError("report_too_large")
    return data


def eligible(record: dict, org: str, *, now: datetime | None = None) -> None:
    now = now or datetime.now(timezone.utc)
    provenance = record.get("provenance") or {}
    permission = str(provenance.get("permission", "")).upper()
    provider = record.get("provider_id") or provenance.get("provider_id")
    if provider and not ProviderPolicyRegistry().policies_for(str(provider)):
        raise DeliveryPolicyError("unknown_provider")
    if (str(record.get("organization_id")) != str(org)
            or record.get("lifecycle_status") != "ACTIVE"
            or permission not in {"ALLOWED", "AUTHORIZED", "FIRST_PARTY", "PUBLIC"}
            or record.get("restrictions")):
        raise DeliveryPolicyError("evidence_not_exportable")
    until = record.get("retention_until")
    if until:
        expiry = datetime.fromisoformat(str(until).replace("Z", "+00:00"))
        if expiry.tzinfo is None or expiry <= now:
            raise DeliveryPolicyError("evidence_expired")
    allowed, _ = _reference_permission(record, DownstreamOperation.EXPORT, tenant_id=str(org))
    if not allowed:
        raise DeliveryPolicyError("provider_export_denied")
    for field in ("canonical_entity", "identity_digest", "source_observed_at", "collected_at"):
        if not record.get(field):
            raise DeliveryPolicyError("incomplete_evidence")


def build_report(org: str, kind: str, source_id: str, records: list[dict],
                 *, analyst: dict | None = None, missing: list[str] | None = None,
                 ai_narrative: dict | None = None,
                 model_id: str | None = None,
                 prompt_version: str | None = None,
                 evidence_snapshot_id: str | None = None,
                 generated_at: datetime | None = None) -> dict:
    if kind not in KINDS or len(records) > MAX_RECORDS:
        raise DeliveryPolicyError("report_bounds")
    org, source_id = str(uuid.UUID(str(org))), str(uuid.UUID(str(source_id)))
    facts = []
    for record in records:
        eligible(record, org)
        # Explicit projection excludes storage paths and encrypted/internal fields.
        facts.append({key: record.get(key) for key in (
            "canonical_entity", "identity_digest", "investigation_id",
            "source_observed_at", "collected_at", "source", "provenance",
            "restrictions", "uncertainty", "payload", "reference_version",
            "algorithm_version", "transformation_version",
        )})
    facts.sort(key=lambda item: (str(item["source_observed_at"]), str(item["identity_digest"])))
    result = {
        "schema": "proteus.report/1", "organization_id": org,
        "kind": kind, "source_id": source_id, "facts": facts,
        "analyst_decisions": analyst or {}, "ai_narrative": ai_narrative,
        "missing_evidence": missing or ([] if facts else ["NO_ELIGIBLE_EVIDENCE"]),
        "assessment": {"policy_version": "DIE-15/report-v1", "mode": "SHADOW",
                       "calibration": "NOT_DEMONSTRATED",
                       "confirmed_maliciousness": "NOT_ESTABLISHED"},
        "restrictions": ["AUTHORIZED_RECIPIENTS_ONLY"],
    }
    if model_id:
        result["model_id"] = model_id
    if prompt_version:
        result["prompt_version"] = prompt_version
    if evidence_snapshot_id:
        result["evidence_snapshot_id"] = evidence_snapshot_id
    if generated_at:
        result["generated_at"] = generated_at.isoformat() if isinstance(generated_at, datetime) else str(generated_at)
    result["input_digest"] = hashlib.sha256(canonical(result)).hexdigest()
    return json.loads(canonical(result))


def _stable_id(kind: str, value: str) -> str:
    digest = hashlib.sha256(value.encode()).digest()
    return kind + "--" + str(uuid.UUID(bytes=digest[:16], version=4))


def render(report: dict, kind: str) -> tuple[bytes, str]:
    data = canonical(report)
    if kind == "json":
        return data, "application/json"
    if kind == "csv":
        output = io.StringIO(newline="")
        writer = csv.writer(output)
        writer.writerow(["section", "value_json"])
        for key, value in sorted(report.items()):
            # JSON quoting prevents formula execution for string values.
            writer.writerow([key, canonical(value).decode()])
        result, media = output.getvalue().encode(), "text/csv"
    elif kind == "pdf":
        from reportlab.pdfgen.canvas import Canvas
        output = io.BytesIO()
        pdf = Canvas(output, pagesize=(595, 842), invariant=1, pageCompression=1)
        lines = []
        for line in json.dumps(report, sort_keys=True, indent=2, ensure_ascii=False).splitlines():
            lines.extend(textwrap.wrap(line, width=90, replace_whitespace=True) or [""])
        if len(lines) > 3000:
            raise DeliveryPolicyError("pdf_page_limit")
        for start in range(0, len(lines), 60):
            pdf.setFont("Courier", 8)
            for index, line in enumerate(lines[start:start + 60]):
                pdf.drawString(30, 810 - index * 12, line)
            pdf.showPage()
        pdf.save()
        result, media = output.getvalue(), "application/pdf"
    elif kind == "stix":
        import stix2
        objects = []
        for fact in report["facts"]:
            timestamp = datetime.fromisoformat(fact["source_observed_at"].replace("Z", "+00:00"))
            domain = stix2.DomainName(value=fact["canonical_entity"])
            identity = report["input_digest"] + fact["identity_digest"]
            observation = stix2.ObservedData(
                id=_stable_id("observed-data", identity),
                created=timestamp, modified=timestamp,
                first_observed=timestamp, last_observed=timestamp,
                number_observed=1, object_refs=[domain.id],
                labels=["unconfirmed-observation", "uncalibrated"],
            )
            note = stix2.Note(
                id=_stable_id("note", identity), created=timestamp, modified=timestamp,
                content=canonical({"provenance": fact["provenance"],
                                   "uncertainty": fact["uncertainty"],
                                   "restrictions": report["restrictions"],
                                   "evidence_digest": fact["identity_digest"]}).decode(),
                object_refs=[observation.id],
            )
            objects.extend([domain, observation, note])
        objects = list({obj.id: obj for obj in objects}.values())
        bundle = stix2.Bundle(id=_stable_id("bundle", report["input_digest"]), objects=objects)
        result, media = bundle.serialize(sort_keys=True).encode(), "application/stix+json"
        stix2.parse(result.decode(), allow_custom=False)
    else:
        raise DeliveryPolicyError("unsupported_report_format")
    if len(result) > MAX_PAYLOAD_BYTES:
        raise DeliveryPolicyError("report_too_large")
    return result, media
