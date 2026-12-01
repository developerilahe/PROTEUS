"""Ownership-gated CT enrichment readiness prototype (provider stays disabled)."""
from __future__ import annotations

import uuid

from tests.cp92e import models as e_models
from tests.cp92f import association, ownership

from . import registry as registry_module


def enrich(organization_id: uuid.UUID, official_domain: str,
           observations: tuple[e_models.CandidateObservation, ...],
           *, registry: registry_module.OwnershipRegistry,
           now: str | None = None) -> dict:
    """Filter CT observations through ownership safety; no provider call."""
    results = []
    for item in observations:
        state = registry.state_for_domain(
            organization_id, item.registrable, now=now
        )
        ownership_result = {
            "state": state,
            "reserved_name": ownership.classify(
                item.domain, (), now=now or item.collected_at
            )["reserved_name"],
        }
        decision = association.assess(
            item, official_domain, ownership_result=ownership_result
        )
        results.append({
            "observation": item.to_dict(),
            "ownership_state": state,
            "investigation_eligible": decision.investigation_eligible,
            "threat_points": decision.threat_points,
        })
    return {
        "provider": "sslmate-ct-search",
        "live_provider_called": False,
        "protected_domain": official_domain,
        "results": results,
        "calls_for_investigation": sum(
            1 for row in results if row["investigation_eligible"]
        ),
        "automatic_threat_points": 0,
        "note": "CT issuance is not maliciousness; absence is not safety",
    }
