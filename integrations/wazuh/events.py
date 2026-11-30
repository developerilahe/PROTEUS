"""Map persisted scan contracts to minimal events, without changing assessments."""
from datetime import datetime, timezone
from typing import Literal
from urllib.parse import urlsplit
from uuid import UUID, uuid5, NAMESPACE_URL

import idna
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

EventType = Literal[
    "lookalike_domain_observed", "potential_impersonation", "credential_form_detected",
    "domain_infrastructure_changed", "scan_failed",
]
LEVELS = {
    "lookalike_domain_observed": {3, 5}, "potential_impersonation": {8},
    "credential_form_detected": {10}, "domain_infrastructure_changed": {5},
    "scan_failed": {4},
}
DESCRIPTIONS = {
    "lookalike_domain_observed": "Lookalike domain has current supporting evidence; maliciousness is unconfirmed.",
    "potential_impersonation": "Inspected candidate page references the protected brand; investigate possible impersonation.",
    "credential_form_detected": "Inspected candidate contains credential-entry inputs; credential theft is unconfirmed.",
    "domain_infrastructure_changed": "Verified infrastructure observations changed; change alone does not imply abuse.",
    "scan_failed": "Scan could not complete; review PROTEUS operational logs.",
}


def domain(value):
    return idna.encode(str(value).rstrip("."), uts46=True, std3_rules=True).decode().lower()


class SecurityEvent(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    schema_version: Literal["1"] = "1"
    source: Literal["proteus"] = "proteus"
    event_id: UUID
    timestamp: datetime
    event_type: EventType
    scan_id: UUID
    organization_id: UUID
    protected_domain: str | None = None
    candidate: str | None = None
    risk_score: int | None = Field(default=None, ge=0, le=100)
    confidence: int | None = Field(default=None, ge=0, le=100)
    evidence_status: Literal["current_observation", "verified_change", "operational"]
    evidence_refs: tuple[str, ...] = ()
    alert_level: int
    description: str

    @field_validator("protected_domain", "candidate")
    @classmethod
    def valid_domain(cls, value):
        return domain(value) if value is not None else None

    @field_validator("timestamp")
    @classmethod
    def utc(cls, value):
        if value.tzinfo is None:
            raise ValueError("timestamp must have a timezone")
        return value.astimezone(timezone.utc)

    @model_validator(mode="after")
    def valid_evidence(self):
        if self.alert_level not in LEVELS[self.event_type]:
            raise ValueError("invalid alert level for event type")
        expected = ("operational" if self.event_type == "scan_failed" else
                    "verified_change" if self.event_type == "domain_infrastructure_changed" else
                    "current_observation")
        if self.evidence_status != expected:
            raise ValueError("invalid evidence status")
        if expected != "operational" and (not self.candidate or not self.evidence_refs):
            raise ValueError("finding events require candidate and evidence references")
        if self.description != DESCRIPTIONS[self.event_type]:
            raise ValueError("description must use the evidence-safe template")
        return self


def _event(kind, *, scan_id, organization_id, timestamp, protected_domain=None,
           candidate=None, refs=(), risk=None, confidence=None, level=None):
    scan_id = UUID(str(scan_id))
    organization_id = UUID(str(organization_id))
    identity = f"proteus:v1:{organization_id}:{scan_id}:{candidate}:{kind}"
    return SecurityEvent(
        event_id=uuid5(NAMESPACE_URL, identity), timestamp=timestamp,
        event_type=kind, scan_id=scan_id, organization_id=organization_id,
        protected_domain=protected_domain, candidate=candidate,
        risk_score=risk, confidence=confidence, evidence_refs=tuple(sorted(set(refs))),
        alert_level=level if level is not None else min(LEVELS[kind]),
        evidence_status=("operational" if kind == "scan_failed" else
                         "verified_change" if kind == "domain_infrastructure_changed" else
                         "current_observation"), description=DESCRIPTIONS[kind],
    )


def scan_events(results, organization_id):
    """Only current, positive, non-fixture findings can emit investigation events.

    Provenance is supplied by the worker's authorized organization, never taken
    from a finding. References are JSON pointers into that persisted scan; raw
    observation values, URLs, form fields and provider responses are excluded.
    """
    payload = results.model_dump(mode="json")
    events = []
    for index, finding in enumerate(payload["findings"]):
        verification = finding.get("verification") or {}
        if (not payload["online_enrich"] or finding["status"] == "FIXTURE"
                or verification.get("observation") != "CURRENT_OBSERVATION"
                or verification.get("polarity") != "POSITIVE"
                or verification.get("disposition") != "EVIDENCE_BACKED_FINDING"
                or verification.get("provenance") == "fixture"
                or verification.get("contradictory") or not verification.get("eligible")):
            continue
        candidate = domain(finding["candidate"]["domain"])
        protected = domain(payload["brand"])
        if candidate == protected:
            continue
        pointer = f"scan:{payload['scan_id']}#/findings/{index}"
        assessment = finding.get("threat_assessment") or {}
        modern = assessment.get("assessment_version") not in {None, "legacy"}
        common = dict(scan_id=payload["scan_id"], organization_id=organization_id,
                      timestamp=results.completed_at, protected_domain=protected,
                      candidate=candidate,
                      risk=assessment.get("threat_risk_score") if modern else finding.get("score"),
                      confidence=assessment.get("evidence_confidence_score") if modern else finding.get("confidence_score"))
        inspection = finding.get("inspection") or {}
        # A redirect onto the protected website must not implicate the candidate
        # with that legitimate site's login form or brand content.
        inspected_candidate = (
            verification.get("website") == "ACTIVE"
            and inspection.get("domain") == candidate
            and urlsplit(inspection.get("final_url", "")).hostname == candidate
        )
        credential = inspected_candidate and any(
            form.get("form_type") in {"login", "auth", "signin", "otp"}
            or any((field.get("type") or "").lower() == "password" for field in form.get("fields", []))
            for form in inspection.get("forms", [])
        )
        brand_label = protected.split(".")[0]
        impersonation = inspected_candidate and any(
            str(mention).lower() in {protected, brand_label}
            for mention in inspection.get("brand_mentions", [])
        )
        # Emit one strongest observation, avoiding three alerts for one page.
        if credential:
            events.append(_event("credential_form_detected", refs=[pointer + "/inspection/forms"], **common))
        elif impersonation:
            events.append(_event("potential_impersonation", refs=[pointer + "/inspection/brand_mentions"], **common))
        else:
            suspicious = assessment.get("threat_risk_tier") in {"WATCH", "HIGH", "CRITICAL"} and modern
            events.append(_event("lookalike_domain_observed", refs=[pointer + "/verification"],
                                 level=5 if suspicious else 3, **common))
        # This summary is scan-wide and copied to every finding: filter by entity.
        history = finding.get("historical_intelligence") or {}
        change_refs = []
        if history.get("status") == "available":
            for summary_index, summary in enumerate(history.get("change_summary", [])):
                if summary.get("available") is not True:
                    continue
                for change_index, change in enumerate(summary.get("changes", [])):
                    if (change.get("entity_key") == candidate
                            and change.get("outcome") in {"ADDED", "CHANGED", "REMOVED_AUTHORITATIVE"}
                            and change.get("field") in INFRASTRUCTURE_FIELDS
                            and change.get("previous_observation_id")
                            and change.get("current_observation_id")
                            and change["previous_observation_id"] != change["current_observation_id"]):
                        change_refs.append(pointer + f"/historical_intelligence/change_summary/{summary_index}/changes/{change_index}")
        if change_refs:
            events.append(_event("domain_infrastructure_changed", refs=change_refs, **common))
    return events


INFRASTRUCTURE_FIELDS = frozenset({
    "A", "AAAA", "MX", "NS", "SPF", "DMARC", "registrar", "nameservers",
    "dnssec", "fingerprint", "issuer", "san", "validity",
})


def failure_event(scan_id, organization_id, timestamp=None):
    # Exception text can include credentials, URLs, SQL or raw provider payloads.
    return _event("scan_failed", scan_id=scan_id, organization_id=organization_id,
                  timestamp=timestamp or datetime.now(timezone.utc))
