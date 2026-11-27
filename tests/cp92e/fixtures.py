"""Synthetic passive observations for functional validation only.

None of these domain strings is copied from a malicious dataset label. They
must never be used to claim real-world incremental discovery coverage.
"""
from __future__ import annotations

from . import models

COLLECTED_AT = "2026-11-27T00:00:00+00:00"
OBSERVED_AT = "2026-11-20T00:00:00+00:00"


def observation(domain: str, protected: str, *, association: str = "WEAK",
                freshness: str = "CURRENT", source: str = "offline-fixture",
                observed_at: str | None = OBSERVED_AT) -> models.CandidateObservation:
    return models.CandidateObservation(
        domain=domain, protected_domain=protected,
        discovery_source=source, discovery_method="certificate_transparency",
        provider_id="fixture", upstream_id="fixture-record",
        observed_at=observed_at, collected_at=COLLECTED_AT,
        source_record_id="fixture-record-1",
        discovery_reason="synthetic CT name observation",
        brand_association=association, source_confidence="MEDIUM",
        source_independence="UNKNOWN", freshness=freshness,
        safe_metadata_ref="ct:fixture", provenance={"source": "fixture"},
    )


PASSIVE = (
    observation("microsoft-support.example", "microsoft.com", association="STRONG"),
    observation("login-metamask.example", "metamask.io", association="STRONG"),
    observation("whatsapp-verify.example", "whatsapp.com", association="STRONG"),
    observation("random-hosting.example", "ebay.com", association="WEAK",
                freshness="HISTORICAL"),
    observation("unknown-brand.example", "usps.com", association="NONE",
                observed_at=None, freshness="UNKNOWN"),
)
