"""Exact offline tests for the DIE-05B-R IPinfo Lite evidence adapter."""
from __future__ import annotations

import json
from pathlib import Path

from experiments.discovery import contracts
from experiments.discovery.adapters import ipinfo as adapter
from experiments.discovery.contracts import (
    CollectionOutcome,
    DiscoveryOrigin,
    Freshness,
    Provenance,
)
from experiments.providers.ipinfo import ATTRIBUTION_NOTE, LICENSE_REF

_ROOT = Path(__file__).resolve().parents[2]
LITE = {
    "ip": "8.8.8.8",
    "asn": "AS15169",
    "as_name": "Google LLC",
    "as_domain": "google.com",
    "country_code": "US",
    "country": "United States",
    "continent_code": "NA",
    "continent": "North America",
    "collected_at": "2026-11-29T00:00:00+00:00",
    "license_ref": LICENSE_REF,
    "attribution": ATTRIBUTION_NOTE,
    "source_id": "ipinfo:lite",
}


def test_transform_preserves_attribution_provenance_and_semantics():
    observation = adapter.transform_record(LITE, 0)
    assert observation.source_id == "ipinfo"
    assert observation.source_record_id == "ipinfo-lite:8.8.8.8"
    assert observation.original_entity == observation.canonical_entity == "8.8.8.8"
    assert observation.entity_type == "ip"
    assert observation.observation_type is adapter.IpinfoObservationType.IP_ATTRIBUTION
    assert observation.origin is DiscoveryOrigin.KNOWN_ENTITY_ENRICHMENT
    assert observation.provenance is Provenance.PROVIDER_REPORTED
    assert observation.outcome is CollectionOutcome.SUCCESS_WITH_VALUE
    assert observation.freshness is Freshness.UNKNOWN
    assert observation.observed_at is None
    assert observation.collected_at == "2026-11-29T00:00:00+00:00"
    assert observation.license_ref == LICENSE_REF

    metadata = observation.source_metadata
    assert metadata["license_ref"] == LICENSE_REF
    assert metadata["license_status"] == "AUTHORIZED"
    assert metadata["attribution"] == ATTRIBUTION_NOTE
    assert metadata["attribution_required"] is True
    assert metadata["entity_scope"] == "IP_ADDRESS"
    assert metadata["observation_time_supplied"] is False
    assert metadata["collection_time_is_observation_time"] is False
    assert metadata["asn_org_is_site_owner"] is False
    assert metadata["country_is_physical_server_location"] is False
    assert metadata["shared_asn_is_campaign"] is False
    assert metadata["maliciousness_claim"] is False
    assert metadata["threat_verdict"] == contracts.THREAT_VERDICT
    assert "city" in metadata["unavailable_fields"]
    assert "vpn" in metadata["unavailable_fields"]
    assert "proxy" in metadata["unavailable_fields"]
    assert observation.can_introduce_discovery is False
    assert "NON_INDEPENDENT_ORIGIN" in observation.eligibility_reasons()


def test_transform_fails_closed_without_license_or_attribution():
    missing_license = adapter.transform_record(dict(LITE, license_ref=None), 0)
    assert missing_license.observation_type is contracts.ObservationType.FAILURE
    assert missing_license.source_metadata["parse_error"] == "license_not_resolved"

    missing_note = adapter.transform_record(LITE, 0, attribution="  ")
    assert missing_note.observation_type is contracts.ObservationType.FAILURE
    assert missing_note.source_metadata["parse_error"] == "attribution_missing"

    missing_ip = adapter.transform_record({"license_ref": LICENSE_REF}, 0)
    assert missing_ip.source_metadata["parse_error"] == "missing_ip"


def test_parse_records_counts_duplicates_and_rejections():
    batch = adapter.parse_records([LITE, dict(LITE), dict(LITE, license_ref=None)])
    assert len(batch) == 2  # one positive plus one accounted FAILURE
    assert batch.stats.records_read == 3
    assert batch.stats.duplicates_dropped == 1
    assert batch.stats.records_rejected == 1


def test_die03_evidence_has_provenance_license_and_no_observation_time():
    batch = adapter.parse_records([LITE])
    evidence = adapter.to_die03_evidence(batch)
    assert len(evidence) == 1
    item = evidence[0]
    assert item["checkpoint"] == "DIE-03"
    assert item["source"] == "ipinfo:lite"
    assert item["provenance"] == "PROVIDER_REPORTED"
    assert item["entity_scope"] == "IP_ADDRESS"
    assert item["observed_at"] is None
    assert item["observed_at_source"] == "NOT_SUPPLIED_BY_LITE"
    assert item["is_current_observation"] is False
    assert item["collected_at"] == LITE["collected_at"]
    assert item["license_ref"] == LICENSE_REF
    assert item["attribution"] == ATTRIBUTION_NOTE
    assert item["classification"] == "REAL_PROVIDER_EVALUATION"
    assert item["production_equivalent"] is False
    assert item["threat_verdict"] == contracts.THREAT_VERDICT
    assert item["can_introduce_discovery"] is False
    assert json.dumps(item) and LICENSE_REF in json.dumps(item)


def test_compare_with_projection_reports_conflicts_without_reconciling():
    projected = {
        "asn": None,
        "asn_org": "ARIN-NETWORK-HANDLE",
        "country_code": "DE",
        "netblock": "8.8.8.0 - 8.8.8.255",
        "primary_ptr": "dns.google",
    }
    result = adapter.compare_with_projection(LITE, projected)
    assert result["asn_recovered_by_lite"] is True
    assert result["projection_asn_always_unavailable"] is True
    assert result["asn_org_label_conflict"] is True
    assert result["country_conflict"] is True
    assert result["asn_org_and_rdap_network_name_are_different_semantics"] is True
    assert result["registration_country_not_physical_location"] is True
    assert result["ptr_from_existing_projection"] == "dns.google"
    assert result["ptr_not_available_from_lite"] is True
    assert result["shared_asn_not_common_control"] is True
    assert result["city_vpn_proxy_not_available"] is True


def test_no_production_module_imports_the_ipinfo_experiment():
    sources = [(_ROOT / "app.py").read_text(encoding="utf-8")]
    sources.extend(
        path.read_text(encoding="utf-8") for path in (_ROOT / "core").rglob("*.py")
    )
    for text in sources:
        # Production must not import the experimental provider package. The
        # documented Lite endpoint URL itself is allowed in the production
        # adapter's allowlist.
        assert "experiments.providers.ipinfo" not in text
        assert "from experiments" not in text and "import experiments" not in text
