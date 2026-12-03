"""Parse existing provider records without promoting association to a verdict."""
from __future__ import annotations

import hashlib
from typing import Any
from urllib.parse import urlsplit

from core.identity import parse_domain_identity
from experiments.discovery.contracts import (
    CollectionOutcome, DiscoveryObservation, DiscoveryOrigin, Freshness,
    ObservationType, Provenance,
)


def parse_indicators(provider: str, payload: dict[str, Any], acquired_at: str,
                     *, pulse: dict[str, Any] | None = None) -> list[DiscoveryObservation]:
    """Retain only domain/URL records; URL paths never become domain identities."""
    pulse = pulse or {}
    if provider == "OTX":
        rows = payload.get("indicators", payload.get("results", []))
    elif provider == "Pulsedive":
        rows = payload.get("results", [])
    elif provider == "abuse.ch":
        rows = payload.get("urls", [])
    elif provider == "WhoisFreaks":
        rows = payload.get("whois_domains_historical", [])
    else:
        raise ValueError("unqualified indicator provider")
    if not isinstance(rows, list):
        raise ValueError("invalid indicator response")
    observations = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        kind = str(row.get("type", "url" if provider == "abuse.ch" else "domain")).lower()
        if kind not in {"domain", "hostname", "url"}:
            continue
        value = row.get("indicator") or row.get("url") or row.get("domain_name")
        if not isinstance(value, str):
            continue
        try:
            hostname = urlsplit(value).hostname if kind == "url" else value
            identity = parse_domain_identity(hostname or "")
        except ValueError:
            continue
        if not identity.registrable_domain:
            continue
        observed = (row.get("stamp_seen") or row.get("date_added") or
                    row.get("created") or pulse.get("modified") or pulse.get("created"))
        category = "UNKNOWN"
        if provider == "abuse.ch":
            category = str(row.get("threat") or "malware_download")
        elif provider == "Pulsedive":
            threats = (row.get("summary") or {}).get("threats", [])
            category = ",".join(sorted({
                str(t["category"]) for t in threats if isinstance(t, dict) and t.get("category")
            })) or "UNKNOWN"
        elif provider == "OTX":
            category = ",".join(str(t) for t in pulse.get("tags", [])) or "UNKNOWN"
        tlp = str(pulse.get("TLP", pulse.get("tlp", "unknown"))).lower()
        reference = str(pulse.get("id") or row.get("iid") or row.get("id") or "")
        record = hashlib.sha256(f"{provider}:{reference}:{value}".encode()).hexdigest()
        observations.append(DiscoveryObservation(
            source_id=provider, observation_type=(
                ObservationType.ZONE_PRESENCE if provider == "WhoisFreaks"
                else ObservationType.THREAT_REPORT),
            original_entity=value, canonical_entity=identity.canonical_hostname,
            canonical_hostname=identity.canonical_hostname,
            registrable_domain=identity.icann_registrable_domain,
            origin=DiscoveryOrigin.INDEPENDENT_OBSERVATION,
            source_record_id=record, observed_at=observed, collected_at=acquired_at,
            freshness=Freshness.UNKNOWN, provenance=Provenance.PROVIDER_REPORTED,
            outcome=CollectionOutcome.SUCCESS_WITH_VALUE,
            license_ref=f"{provider}:LOCAL_RESEARCH_ONLY",
            source_metadata={
                "identity_validation": "VALID", "entity_scope": "DOMAIN",
                "original_indicator_type": kind, "provider_threat_category": category,
                "pulse_reference": reference, "tlp": tlp,
                "display_allowed": provider != "OTX" or tlp in {"white", "clear"},
                "retention_days": 30, "maliciousness": "UNKNOWN",
            },
        ))
    return observations
