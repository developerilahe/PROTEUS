"""Static registry of experimental source adapters (no live clients)."""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class SourceSpec:
    source_id: str
    category: str
    adapter: str
    discovery_capability: bool
    enrichment_capability: bool
    offline_only: bool = True
    license_status: str = "UNRESOLVED"
    note: str = ""


SOURCES: dict[str, SourceSpec] = {
    "ct_observation": SourceSpec(
        "ct_observation", "certificate_transparency",
        "experiments.discovery.adapters.certificate_transparency",
        True, True, note="Broad CT snapshot observations; exact-domain lookup is enrichment only.",
    ),
    "zone_observation": SourceSpec(
        "zone_observation", "registry_zone",
        "experiments.discovery.adapters.zone_observation",
        True, False, note="Zone presence is not registration recency.",
    ),
    "threat_report": SourceSpec(
        "threat_report", "external_threat_report",
        "experiments.discovery.adapters.threat_report",
        True, True, note="Report scope must remain URL/hostname-specific.",
    ),
    "passive_dns": SourceSpec(
        "passive_dns", "passive_dns",
        "experiments.discovery.adapters.passive_dns",
        True, True, note="Source-specific first-seen semantics; no global novelty claim.",
    ),
    "nrd_sample": SourceSpec(
        "nrd_sample", "newly_registered_domain",
        "experiments.discovery.adapters.nrd_sample",
        True, False, offline_only=True, license_status="UNRESOLVED",
        note=(
            "Offline source-shaped WhoisFreaks-like NRD sample only: registry "
            "creation dates, never NOD/NOH first observation or activation; "
            "real mode requires explicit license authorization."
        ),
    ),
}


def get_source(source_id: str) -> SourceSpec:
    try:
        return SOURCES[source_id]
    except KeyError as exc:
        raise ValueError(f"unknown experimental source: {source_id}") from exc
