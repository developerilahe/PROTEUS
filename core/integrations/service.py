"""Event creation from persisted application sources inside the caller transaction."""
from sqlalchemy import text

from core.integrations.events import security_event
from core.integrations.protocol import DeliveryPolicyError
from core.reporting.service import load_report
from persistence.integration_store import IntegrationStore


async def enqueue_source(db, org, actor, source_kind, source_id):
    store = IntegrationStore(db, org, actor)
    role = await store.bind()
    if role == "viewer":
        raise DeliveryPolicyError("event_creation_denied")
    report = await load_report(db, org, actor, source_kind, source_id)
    if not report["facts"]:
        raise DeliveryPolicyError("eligible_evidence_required")
    if source_kind == "monitoring":
        source = (await db.execute(text(
            "SELECT condition_id FROM alert_occurrences WHERE organization_id=:org AND occurrence_id=:id"),
            {"org": org, "id": source_id})).mappings().one()
        version, condition, priority = 1, str(source["condition_id"]), None
    elif source_kind == "case":
        version = report["analyst_decisions"]["version"]
        condition, priority = None, report["analyst_decisions"]["priority"]
    else:
        raise DeliveryPolicyError("invalid_event_source")
    event = security_event(report, event_type="monitoring.observation" if source_kind == "monitoring"
                           else "case.activity", source_id=str(source_id), version=version,
                           condition_id=condition, analyst_priority=priority)
    event["report_digest"] = report["input_digest"]
    return await store.enqueue(event, source_kind=source_kind, source_id=source_id,
                               evidence_refs=[fact["identity_digest"] for fact in report["facts"]])


async def enqueue_monitoring(db, org, occurrence_id):
    actor = await db.scalar(text(
        "SELECT i.authorized_by FROM organization_integrations i "
        "WHERE i.organization_id=:org AND i.enabled AND i.authorized AND i.deleted_at IS NULL "
        "AND i.event_types @> '[\"monitoring.observation\"]'::jsonb LIMIT 1"), {"org": org})
    if actor:
        try:
            await enqueue_source(db, org, actor, "monitoring", occurrence_id)
        except DeliveryPolicyError:
            # An ineligible observation must still persist for internal review.
            # Nothing is enqueued or transmitted when its evidence is unavailable.
            return
