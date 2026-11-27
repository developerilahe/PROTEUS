"""Synthetic ownership, observation and zone fixtures (no real provider data)."""
from __future__ import annotations

from tests.cp92e import models

COLLECTED_AT = "2026-11-27T00:00:00+00:00"
SNAPSHOT_DATE = "2026-11-26T00:00:00+00:00"
STALE_DATE = "2024-01-01T00:00:00+00:00"


def observed(domain: str, protected: str = "acmecorp.com", *,
             association: str = "STRONG", source: str = "czds-fixture") -> models.CandidateObservation:
    return models.CandidateObservation(
        domain=domain, protected_domain=protected,
        discovery_source=source, discovery_method="zone_file_registration",
        provider_id="fixture", upstream_id="fixture-record",
        observed_at=SNAPSHOT_DATE, collected_at=COLLECTED_AT,
        source_record_id=f"fixture:{domain}",
        discovery_reason="synthetic registration observation",
        brand_association=association, source_confidence="LOW",
        source_independence="UNKNOWN", freshness="HISTORICAL",
        safe_metadata_ref="zone:fixture", provenance={"source": "fixture"},
    )


# Six names recorded from the single CP9.2E live SSLMate query for example.com.
CP92E_LIVE_RESERVED_NAMES = (
    "example.edu", "example.net", "example.org",
    "www.example.edu", "www.example.net", "www.example.org",
)

ZONE_LINES = [
    "$ORIGIN example-zone.test.",
    "; comment",
    "acmecorp-login.com. 3600 IN A 192.0.2.10",
    "acmecorp-secure.com. 3600 IN A 192.0.2.11",
    "acmecorp.example.com. 3600 IN A 192.0.2.12",
    "acmecorp.com. 3600 IN A 192.0.2.1",
    "acmecorp-login.com. 3600 IN A 192.0.2.10",
    "unrelated-domain.com. 3600 IN A 192.0.2.20",
    "not a valid domain",
]
