"""Bounded synthetic zone-file ingestion for offline discovery experiments."""
from __future__ import annotations

from datetime import datetime, timezone

from core.normalize import is_valid_domain, registrable_domain, to_ascii

from tests.cp92e import models

from . import association, ownership

MAX_LINES = 10_000
MAX_LINE_CHARS = 512
MAX_RECORDS = 500


def _freshness(observed_at: str, collected_at: str) -> str:
    observed = datetime.fromisoformat(observed_at.replace("Z", "+00:00"))
    collected = datetime.fromisoformat(collected_at.replace("Z", "+00:00"))
    return "HISTORICAL" if (collected - observed).days >= 1 else "CURRENT"


def ingest_zone(lines: list[str], protected_domain: str, *,
                snapshot_date: str, collected_at: str,
                ownership_evidence: tuple[ownership.OwnershipEvidence, ...],
                max_lines: int = MAX_LINES,
                max_line_chars: int = MAX_LINE_CHARS,
                max_records: int = MAX_RECORDS) -> dict:
    """Parse a bounded zone snapshot into ownership-aware observations."""
    if len(lines) > max_lines:
        raise ValueError("zone input exceeds line limit")
    if not is_valid_domain(protected_domain):
        raise ValueError("invalid protected domain")

    seen: set[str] = set()
    rejected: list[dict] = []
    observations: list[models.CandidateObservation] = []
    for number, raw in enumerate(lines, 1):
        if len(raw) > max_line_chars:
            rejected.append({"line": number, "reason": "LINE_TOO_LONG"})
            continue
        text = raw.strip()
        if not text or text.startswith(";"):
            continue
        name = text.split()[0].rstrip(".").lower()
        domain = to_ascii(name)
        if not is_valid_domain(domain):
            rejected.append({"line": number, "reason": "INVALID_DOMAIN"})
            continue
        registered = registrable_domain(domain)
        if registered in seen:
            rejected.append({"line": number, "reason": "DUPLICATE"})
            continue
        seen.add(registered)
        if registered == registrable_domain(protected_domain):
            rejected.append({"line": number, "reason": "OWNED_REGISTRABLE"})
            continue
        if len(observations) >= max_records:
            rejected.append({"line": number, "reason": "RECORD_CAP"})
            continue
        observations.append(models.CandidateObservation(
            domain=registered,
            protected_domain=protected_domain,
            discovery_source="czds-fixture",
            discovery_method="zone_file_registration",
            provider_id="icann-czds",
            upstream_id="zone-file",
            observed_at=snapshot_date,
            collected_at=collected_at,
            source_record_id=f"zone:{number}:{registered}",
            discovery_reason="registrable domain appears in a zone snapshot",
            source_confidence="LOW",
            source_independence="UNKNOWN",
            freshness=_freshness(snapshot_date, collected_at),
            safe_metadata_ref="zone:rr",
            provenance={"source": "synthetic-zone-fixture", "line": str(number)},
        ))

    batch = models.DiscoveryBatch(
        protected_domain=protected_domain,
        observations=tuple(observations),
        source_id="czds-fixture",
        requested_at=collected_at,
        completed_at=collected_at,
        request_count=0,
    )
    result = association.apply_batch(
        batch, protected_domain, evidence=ownership_evidence, now=collected_at
    )
    return {
        "schema_version": "cp92f-zone-experiment-1",
        "protected_domain": protected_domain,
        "snapshot_date": snapshot_date,
        "collected_at": collected_at,
        "input_lines": len(lines),
        "accepted_records": len(observations),
        "rejected": rejected,
        "note": "synthetic fixture only; no real CZDS data was downloaded",
        "observations": result["assessments"],
        "calls_for_investigation": result["calls_for_investigation"],
        "automatic_threat_points": 0,
    }
