"""Security observations are neither transport receipts nor SOC incidents."""
import uuid

from core.integrations.protocol import DeliveryPolicyError
from core.reporting.formats import canonical

EVENT_TYPES = frozenset({"monitoring.observation", "case.activity"})


def security_event(report: dict, *, event_type: str, source_id: str, version: int,
                   condition_id: str | None = None,
                   analyst_priority: str | None = None) -> dict:
    if event_type not in EVENT_TYPES or version < 1:
        raise DeliveryPolicyError("invalid_event")
    org = report["organization_id"]
    source_id = str(uuid.UUID(source_id))
    identity = f"{org}:{event_type}:{source_id}:{version}:{report['input_digest']}"
    event_id = str(uuid.uuid5(uuid.NAMESPACE_URL, identity))
    facts = report["facts"]
    event = {
        "schema": "proteus.security-event/1", "event_id": event_id,
        "organization_id": org, "event_type": event_type,
        "category": "security_observation", "version": version,
        "canonical_entities": sorted({fact["canonical_entity"] for fact in facts}),
        "observed_at": max((fact["source_observed_at"] for fact in facts), default=None),
        "collected_at": max((fact["collected_at"] for fact in facts), default=None),
        "condition_id": condition_id,
        "occurrence_id": source_id if event_type == "monitoring.observation" else None,
        "case_id": source_id if event_type == "case.activity" else None,
        "investigation_ids": sorted({str(fact["investigation_id"]) for fact in facts
                                    if fact["investigation_id"]}),
        "evidence": facts, "analyst_priority": analyst_priority,
        "assessment": report["assessment"], "restrictions": report["restrictions"],
        "policy_version": "DIE-15/event-v1", "downstream_incident_created": False,
        "deep_link": f"/{'monitoring' if event_type.startswith('monitoring') else 'cases'}"
                     f"?organization_id={org}&source_id={source_id}",
    }
    canonical(event)
    return event
