"""Tests for IPinfo provider-label evidence observations (PDEI-02).

Verifies that IPinfo Lite labels (ASN, organization, ASN domain, country,
country code, continent, continent code) normalize cleanly through the
existing projection/adapter path with and without native IP infrastructure
records, with zero duplicate observations, accurate lineage, and no invented
observation timestamps or missing fields. Offline only.
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from core.enrichment.infrastructure import IPINFO_LITE_ATTRIBUTION, IPINFO_LITE_LICENSE_REF
from core.enrichment.models import (
    DnsEnrichment,
    DomainEnrichment,
    IpInfrastructure,
    LookupResult,
    LookupStatus,
    NetworkRegistration,
)
from core.intelligence.adapters import observations_from_enrichment


def _labels(**overrides):
    base = {
        "ip": "8.8.8.8",
        "source": "ipinfo:lite",
        "provenance": "PROVIDER_REPORTED",
        "asn": "AS15169",
        "asn_org": "Google LLC",
        "asn_domain": "google.com",
        "country": "United States",
        "country_code": "US",
        "continent": "North America",
        "continent_code": "NA",
        "observed_at": None,
        "collected_at": "2026-01-02T00:00:00Z",
        "license_ref": IPINFO_LITE_LICENSE_REF,
        "attribution": IPINFO_LITE_ATTRIBUTION,
        "data_use_restrictions": ("ATTRIBUTION_REQUIRED", "SHARE_ALIKE_SA_4.0"),
    }
    base.update(overrides)
    return base


def _enrichment(**kw):
    labels = kw.pop("provider_labels", {"8.8.8.8": _labels()})
    return DomainEnrichment(
        domain="example.com",
        registrable="example.com",
        dns=DnsEnrichment(),
        provider_labels=labels,
        **kw,
    )


def test_ipinfo_labels_produce_single_complete_observation_without_native_infra():
    observations = observations_from_enrichment(
        "example.com", enrichment=_enrichment()
    )
    assert len(observations) == 1
    d = observations[0].to_dict()
    assert d["evidence_type"] == "IP_INFRASTRUCTURE"
    assert d["provider_id"] == "ipinfo"
    assert d["upstream_source"] == "ipinfo:lite"
    assert d["provenance"] == "PROVIDER_REPORTED"
    assert d["polarity"] == "POSITIVE"
    assert d["status"] == "OBSERVED"
    assert d["observed_at"] is None
    assert d["collected_at"] == "2026-01-02T00:00:00Z"
    assert d["license_ref"] == IPINFO_LITE_LICENSE_REF
    assert "CC BY-SA 4.0" in d["attribution"]
    for fragment in ("AS15169", "Google LLC", "google.com", "US", "United States", "NA", "North America"):
        assert fragment in d["value"]
    params = d["comparison_parameters"]
    assert params["asn"] == "AS15169"
    assert params["asn_org"] == "Google LLC"
    assert params["asn_domain"] == "google.com"
    assert params["country"] == "United States"
    assert params["country_code"] == "US"
    assert params["continent"] == "North America"
    assert params["continent_code"] == "NA"
    assert params["observed_at_status"] == "UNKNOWN"
    assert "NO_OBSERVATION_TIME" in d["uncertainty"]


def test_ipinfo_labels_do_not_duplicate_when_native_infra_is_present():
    infra = (
        IpInfrastructure(
            "8.8.8.8",
            registration=LookupResult(
                LookupStatus.FOUND,
                data=NetworkRegistration(name="GOGL", handle="NET-8-8-8-0", country_code="US"),
                source="RDAP:arin",
                checked_at="2026-01-02T00:00:00Z",
            ),
            ptr=LookupResult(
                LookupStatus.FOUND,
                data=("dns.google",),
                source="PTR",
                checked_at="2026-01-02T00:00:00Z",
            ),
        ),
    )
    observations = observations_from_enrichment(
        "example.com", enrichment=_enrichment(infrastructure=infra)
    )
    ipinfo_obs = [o for o in observations if "ipinfo" in (o.provider_id + o.upstream_source).lower()]
    assert len(ipinfo_obs) == 1


def test_ipinfo_empty_labels_produce_no_observations():
    observations = observations_from_enrichment(
        "example.com", enrichment=_enrichment(provider_labels={})
    )
    assert observations == []


def test_ipinfo_missing_fields_are_skipped_not_invented():
    observations = observations_from_enrichment(
        "example.com",
        enrichment=_enrichment(
            provider_labels={"8.8.8.8": _labels(asn=None, country=None, continent_code=None)}
        ),
    )
    assert len(observations) == 1
    params = observations[0].to_dict()["comparison_parameters"]
    assert "asn" not in params
    assert "country" not in params
    assert "continent_code" not in params
    assert params["asn_org"] == "Google LLC"
    assert params["country_code"] == "US"
    assert params["continent"] == "North America"


def test_ipinfo_nested_adapter_as_dict_shape_preserves_as_name_and_as_domain():
    nested = {
        "8.8.8.8": {
            "ip": "8.8.8.8",
            "record": {
                "ip": "8.8.8.8",
                "asn": "AS15169",
                "as_name": "Google LLC",
                "as_domain": "google.com",
                "country_code": "US",
                "country": "United States",
                "continent_code": "NA",
                "continent": "North America",
                "collected_at": "2026-01-02T00:00:00Z",
            },
            "provenance": {
                "source_id": "ipinfo:lite",
                "provenance": "PROVIDER_REPORTED",
                "observed_at": None,
                "collection_time": "2026-01-02T00:00:00Z",
                "license_ref": IPINFO_LITE_LICENSE_REF,
                "attribution": IPINFO_LITE_ATTRIBUTION,
            },
            "observed_at": None,
        }
    }
    observations = observations_from_enrichment(
        "example.com", enrichment=_enrichment(provider_labels=nested)
    )
    assert len(observations) == 1
    d = observations[0].to_dict()
    assert d["observed_at"] is None
    assert d["collected_at"] == "2026-01-02T00:00:00Z"
    assert d["comparison_parameters"]["asn"] == "AS15169"
    assert d["comparison_parameters"]["asn_org"] == "Google LLC"
    assert d["comparison_parameters"]["asn_domain"] == "google.com"
    assert d["comparison_parameters"]["continent_code"] == "NA"
